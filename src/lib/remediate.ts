import { execute, queryAll, queryOne } from "./db.ts";
import { fetchAdvisoryExcerpt } from "./feeds/advisoryExcerpt.ts";
import { classifyPlatform } from "./feeds/classify.ts";
import { enrichAdvisoryFromExternalFeeds, enrichCveFromExternalFeeds } from "./feeds/enrich.ts";
import { simplifyWithGemini, summarizeVendorAdvisory } from "./gemini.ts";
import type {
  AdvisoryRecord,
  AffectedTarget,
  CveRecord,
  KbRecord,
  LookupType,
  MappedCveSummary,
  MappedKbSummary,
  PlatformType,
  RemediationCard,
  RemediationStep,
  SysadminSnippets,
} from "./types.ts";

export function parseLookupQuery(raw: string): { type: LookupType; id: string } | null {
  const trimmed = raw.trim();
  const upper = trimmed.toUpperCase();

  if (/^CVE-\d{4}-\d{4,}$/.test(upper)) {
    return { type: "cve", id: upper };
  }
  const kbMatch = upper.match(/^(?:KB)?(\d{6,8})$/);
  if (kbMatch) {
    return { type: "kb", id: `KB${kbMatch[1]}` };
  }
  if (/^(USN-\d+-\d+|DSA-\d+-\d+|RHSA-\d{4}:\d+|ALSA-\d{4}:\d+|RLSA-\d{4}:\d+|PAN-SA-\d{4}-\d+|FG-IR-\d{2}-\d+|JSA\d+)$/.test(upper)) {
    return { type: "advisory", id: upper };
  }
  if (/^(GHSA-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}|cisco-sa-[A-Za-z0-9-]+)$/i.test(trimmed)) {
    return {
      type: "advisory",
      id: trimmed.toLowerCase().startsWith("ghsa-") ? `GHSA-${trimmed.slice(5).toLowerCase()}` : trimmed,
    };
  }
  return null;
}

function buildKbSysadminSnippets(kbId: string): SysadminSnippets {
  const num = kbId.replace(/^KB/i, "");
  return {
    powershellCheck: `Get-HotFix -Id ${kbId} -ErrorAction SilentlyContinue | Select-Object HotFixID, InstalledOn`,
    installCommand: `wusa.exe .\\windows11.0-kb${num}-x64.msu /quiet /norestart`,
    intuneDetection: `if (Get-HotFix -Id "${kbId}" -ErrorAction SilentlyContinue) { Write-Output "Installed"; exit 0 } else { exit 1 }`,
  };
}

function buildLinuxSysadminSnippets(targets: AffectedTarget[], cveOrAdvId: string): SysadminSnippets {
  const pkg = targets.find((t) => t.packageName)?.packageName || "<package>";
  const eco = (targets[0]?.ecosystem || "").toLowerCase();
  const installCmd = eco.includes("red hat") || eco.includes("rocky") || eco.includes("alma")
    ? `sudo dnf update -y ${pkg}`
    : eco.includes("alpine")
      ? `sudo apk update && sudo apk upgrade ${pkg}`
      : `sudo apt-get update && sudo apt-get install --only-upgrade -y ${pkg}`;

  return {
    powershellCheck: `# Check installed package version (${cveOrAdvId})\ndpkg -l ${pkg} 2>/dev/null || rpm -q ${pkg} 2>/dev/null || apk info -v ${pkg}`,
    installCommand: installCmd,
    intuneDetection: `# Verify patched version with Trivy / OpenSCAP / unattended-upgrades\nunattended-upgrades --dry-run --debug`,
  };
}

function buildNetworkSysadminSnippets(cveOrAdvId: string, vendorOrProduct: string, advisoryUrl: string): SysadminSnippets {
  const lower = vendorOrProduct.toLowerCase();
  const cliCheck = lower.includes("forti")
    ? "get system status\ndiagnose sys status"
    : lower.includes("palo") || lower.includes("pan-os")
      ? "show system info"
      : "show version\nshow running-config | include ip http|ssh";

  return {
    powershellCheck: `# Run on device CLI to verify running firmware (${cveOrAdvId}):\n${cliCheck}`,
    installCommand: `# Download fixed firmware from vendor PSIRT & stage during maintenance window:\n# ${advisoryUrl}`,
    intuneDetection: `# Re-scan management/external interface after firmware upgrade:\nnmap -sV -Pn <device-ip>  # or re-run Nessus / Qualys / OpenVAS scan`,
  };
}

function formatTargetRemediation(t: AffectedTarget): string {
  const scope = [t.ecosystem, t.vendor, t.product].filter(Boolean).join(" ").trim();
  const action = t.fixedVersion || t.packageName || "";
  if (scope && action && action !== scope) {
    return `${scope} > ${action}`;
  }
  return scope || action || t.advisoryUrl || "";
}

function buildStep2Instruction(
  targets: AffectedTarget[],
  requiredAction: string | null,
  advisoryUrl: string,
  geminiStep2Action: string | null
): string {
  const formattedTargets = Array.from(
    new Set(targets.map(formatTargetRemediation).filter(Boolean))
  ).slice(0, 3);

  if (formattedTargets.length > 0) {
    return formattedTargets.join(" | ");
  }
  if (geminiStep2Action) {
    return geminiStep2Action;
  }
  if (requiredAction) {
    return requiredAction;
  }
  return `Apply the remediation or configuration change from Step 1 (${advisoryUrl}).`;
}

function buildGenericSysadminSnippets(
  cveId: string,
  advisoryUrl: string,
  platform: PlatformType,
  step2Action: string,
  targets: AffectedTarget[]
): SysadminSnippets {
  const combined = `${advisoryUrl} ${step2Action} ${targets.map((t) => `${t.ecosystem ?? ""} ${t.product ?? ""}`).join(" ")}`.toLowerCase();

  if (combined.includes("office") || combined.includes("microsoft 365") || combined.includes("officesecurityreleases")) {
    return {
      powershellCheck: `Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Office\\ClickToRun\\Configuration" -ErrorAction SilentlyContinue | Select-Object VersionToReport, UpdateChannel`,
      installCommand: `"$env:CommonProgramFiles\\Microsoft Shared\\ClickToRun\\OfficeC2RClient.exe" /update user displaylevel=false forceappshutdown=true`,
      intuneDetection: `# Verify updated Office/Microsoft 365 build against ${advisoryUrl}\n# Remediation: ${step2Action}`,
    };
  }

  if (platform === "macos") {
    return {
      powershellCheck: `# Check macOS / Apple OS version for ${cveId}\nsw_vers`,
      installCommand: `sudo softwareupdate --install --all`,
      intuneDetection: `# Verify patched macOS build against ${advisoryUrl}`,
    };
  }

  return {
    powershellCheck: `# Review Step 1 / vendor advisory for ${cveId}:\n# ${advisoryUrl}`,
    installCommand: `# Apply remediation / configuration change:\n# ${step2Action}`,
    intuneDetection: `# Verify target is patched or mitigated per ${advisoryUrl}`,
  };
}

function highestSeverity(severities: string[]): string {
  const order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"];
  for (const level of order) {
    if (severities.includes(level)) return level;
  }
  return "UNKNOWN";
}

async function resolveSupersededKb(kbId: string): Promise<string> {
  let current = kbId;
  const seen = new Set<string>([current]);
  for (let i = 0; i < 6; i++) {
    const row = await queryOne<{ superseded_by: string | null }>(
      "SELECT superseded_by FROM kbs WHERE kb_id = ?",
      [current]
    );
    if (!row?.superseded_by || seen.has(row.superseded_by)) break;
    seen.add(row.superseded_by);
    current = row.superseded_by;
  }
  return current;
}

export async function lookupRemediation(rawQuery: string, osFilter = "all"): Promise<RemediationCard | null> {
  const parsed = parseLookupQuery(rawQuery);
  if (!parsed) return null;

  const normalizedOs = osFilter.trim() || "all";
  const cacheKey = `v3:${parsed.id}:${normalizedOs}`;
  const cached = await queryOne<{ payload_json: string }>(
    "SELECT payload_json FROM remediation_cache WHERE cache_key = ?",
    [cacheKey]
  );
  if (cached) {
    const card = JSON.parse(cached.payload_json) as RemediationCard;
    return { ...card, cacheStatus: "HIT" };
  }

  let card: RemediationCard | null = null;
  if (parsed.type === "kb") {
    card = await buildKbCard(parsed.id, normalizedOs);
  } else if (parsed.type === "advisory") {
    card = await buildAdvisoryCard(parsed.id, normalizedOs);
  } else {
    card = await buildCveCard(parsed.id, normalizedOs);
  }

  if (card) {
    await execute(
      `INSERT INTO remediation_cache (cache_key, payload_json, created_at)
       VALUES (?, ?, ?)
       ON CONFLICT(cache_key) DO UPDATE SET payload_json = excluded.payload_json, created_at = excluded.created_at`,
      [cacheKey, JSON.stringify(card), new Date().toISOString()]
    );
  }

  return card;
}

/**
 * Bulk triage for network scanner exports (Nessus, Qualys, OpenVAS, Trivy).
 * Deduplicates, caps at 25 items, and sorts by CISA KEV urgency then CVSS score.
 */
export async function lookupBatch(queries: string[], osFilter = "all"): Promise<RemediationCard[]> {
  const uniqueIds = Array.from(
    new Set(
      queries
        .map((q) => parseLookupQuery(q)?.id)
        .filter((id): id is string => Boolean(id))
    )
  ).slice(0, 25);

  const cards = await Promise.all(uniqueIds.map((id) => lookupRemediation(id, osFilter)));
  return cards
    .filter((c): c is RemediationCard => c !== null)
    .sort((a, b) => {
      if (b.impactStats.activelyExploitedCount !== a.impactStats.activelyExploitedCount) {
        return b.impactStats.activelyExploitedCount - a.impactStats.activelyExploitedCount;
      }
      return (b.impactStats.highestCvss ?? 0) - (a.impactStats.highestCvss ?? 0);
    });
}

async function buildKbCard(kbId: string, osFilter: string): Promise<RemediationCard> {
  const kb = await queryOne<KbRecord>("SELECT * FROM kbs WHERE kb_id = ?", [kbId]);
  const latestKbId = kb?.superseded_by ? await resolveSupersededKb(kbId) : kbId;

  const osClause = osFilter !== "all" ? "AND m.os_family = ?" : "";
  const params = osFilter !== "all" ? [kbId, osFilter] : [kbId];

  const mappedRows = await queryAll<{
    cve_id: string;
    title: string;
    severity: string;
    cvss_score: number | null;
    is_kev: number;
    epss_score: number | null;
    os_family: string;
  }>(
    `SELECT DISTINCT c.cve_id, c.title, c.severity, c.cvss_score, c.is_kev, c.epss_score, m.os_family
     FROM cve_kb_map m
     JOIN cves c ON c.cve_id = m.cve_id
     WHERE m.kb_id = ? ${osClause}
     ORDER BY c.is_kev DESC, c.cvss_score DESC NULLS LAST`,
    params
  );

  const uniqueCves = new Map<string, MappedCveSummary>();
  const osSet = new Set<string>();
  for (const r of mappedRows) {
    osSet.add(r.os_family);
    if (!uniqueCves.has(r.cve_id)) {
      uniqueCves.set(r.cve_id, {
        cveId: r.cve_id,
        title: r.title,
        severity: r.severity,
        cvssScore: r.cvss_score,
        isKev: r.is_kev === 1,
        epssScore: r.epss_score,
      });
    }
  }

  const cveList = Array.from(uniqueCves.values());
  const osList = Array.from(osSet);
  const kevCount = cveList.filter((c) => c.isKev).length;
  const maxCvss = cveList.reduce<number | null>(
    (acc, c) => (c.cvssScore !== null && (acc === null || c.cvssScore > acc) ? c.cvssScore : acc),
    null
  );
  const topSeverity = highestSeverity(cveList.map((c) => c.severity));
  const rebootRequired = kb ? kb.reboot_required === 1 : true;

  const targetKb = latestKbId !== kbId ? latestKbId : kbId;
  const targetCatalogUrl = `https://www.catalog.update.microsoft.com/Search.aspx?q=${targetKb}`;

  const headline =
    cveList.length > 0
      ? `Install ${targetKb} to resolve ${cveList.length} ${cveList.length === 1 ? "vulnerability" : "vulnerabilities"}`
      : `Download & install ${kbId} from the Microsoft Update Catalog`;

  const deterministicSummary =
    cveList.length > 0
      ? `Installing ${kbId}${latestKbId !== kbId ? ` (superseded by ${latestKbId})` : ""} closes ${cveList.length} known vulnerabilities${kevCount > 0 ? `, including ${kevCount} actively exploited flaw${kevCount === 1 ? "" : "s"} (CISA KEV)` : ""}${osList.length > 0 ? ` across ${osList.join(", ")}` : ""}.`
      : `${kbId} was not found in the local MSRC bulletin cache yet. You can still download the verified package directly from the Microsoft Update Catalog below.`;

  const { summary, usedGemini } = await simplifyWithGemini(
    {
      kbId,
      supersededBy: latestKbId !== kbId ? latestKbId : null,
      totalCvesResolved: cveList.length,
      activelyExploitedCount: kevCount,
      osList,
      rebootRequired,
      catalogUrl: targetCatalogUrl,
    },
    deterministicSummary
  );

  return {
    query: kbId,
    lookupType: "kb",
    platformType: "windows",
    osFilter,
    cacheStatus: "MISS",
    generatedBy: usedGemini ? "gemini" : "deterministic",
    headline,
    plainEnglishSummary: summary,
    impactStats: {
      totalCvesResolved: cveList.length,
      activelyExploitedCount: kevCount,
      highestSeverity: topSeverity,
      highestCvss: maxCvss,
      epssScore: null,
      rebootRequired,
    },
    osList,
    primaryCatalogUrl: targetCatalogUrl,
    steps: [
      {
        step: 1,
        title: `Download ${targetKb} from Microsoft Update Catalog`,
        instruction: `Open the official Microsoft Update Catalog link and download the package matching your Windows version and architecture (x64 or ARM64).`,
        advisorySummary:
          cveList.length > 0
            ? `${targetKb} is a Microsoft cumulative security update resolving ${cveList.length} ${cveList.length === 1 ? "vulnerability" : "vulnerabilities"}${kevCount > 0 ? ` (${kevCount} actively exploited)` : ""}.`
            : `Download ${targetKb} directly from the official Microsoft Update Catalog for your Windows build and CPU architecture.`,
        summaryPoints: [
          `Patch ID: ${targetKb}${latestKbId !== kbId ? ` (supersedes ${kbId})` : ""}`,
          `Affected OS: ${osList.length > 0 ? osList.join(", ") : "Windows / Windows Server"}`,
          `Scope: ${cveList.length} CVEs${kevCount > 0 ? ` • ${kevCount} CISA KEV` : ""}${topSeverity !== "UNKNOWN" ? ` • Max severity ${topSeverity}` : ""}`,
          `Reboot: ${rebootRequired ? "Required after installation" : "Check installer prompt"}`,
        ],
        link: { label: `Open Microsoft Update Catalog (${targetKb})`, url: targetCatalogUrl },
      },
      {
        step: 2,
        title: "Install the update",
        instruction: `Double-click the downloaded .msu file (or run Windows Update / WSUS / Intune) and follow the prompt to apply ${targetKb}.`,
      },
      {
        step: 3,
        title: rebootRequired ? "Restart & verify installation" : "Verify installation",
        instruction: rebootRequired
          ? `Restart your PC when prompted, then confirm ${targetKb} appears under Settings → Windows Update → Update history.`
          : `Confirm ${targetKb} appears under Settings → Windows Update → Update history.`,
      },
    ],
    sysadmin: buildKbSysadminSnippets(targetKb),
    affectedTargets: [],
    mappedCves: cveList.slice(0, 100),
    mappedKbs: [],
    sources: cveList.length > 0 ? ["MSRC CVRF v3.0", ...(kevCount > 0 ? ["CISA KEV"] : [])] : ["Microsoft Update Catalog"],
    updatedAt: new Date().toISOString(),
  };
}

async function buildAdvisorySummaryForStep1(
  platform: PlatformType,
  id: string,
  advisoryUrl: string,
  targets: AffectedTarget[],
  requiredAction: string | null,
  rawDescription: string,
  severity: string,
  isKev: boolean
): Promise<{ advisorySummary: string; summaryPoints: string[]; step2Instruction: string }> {
  const excerpt = advisoryUrl.includes("catalog.update.microsoft.com")
    ? null
    : await fetchAdvisoryExcerpt(advisoryUrl);

  const affectedLabel =
    targets.length > 0
      ? targets
          .slice(0, 3)
          .map((t) => `${t.ecosystem || t.vendor || ""} ${t.packageName || t.product || ""}`.trim())
          .filter(Boolean)
          .join(", ")
      : "See vendor advisory";

  const fixedLabel =
    targets.find((t) => t.fixedVersion)?.fixedVersion ||
    (requiredAction ? requiredAction : "Latest patched release in vendor advisory");

  const fallback = `${rawDescription.slice(0, 260)}${rawDescription.length > 260 ? "..." : ""}${requiredAction ? ` Action: ${requiredAction}` : ""}`;

  const { summary: advisorySummary, step2Action: geminiStep2 } = await summarizeVendorAdvisory(
    {
      id,
      platform,
      severity,
      activelyExploited: isKev,
      affected: affectedLabel,
      fixedIn: fixedLabel,
      requiredAction,
      description: rawDescription.slice(0, 450),
    },
    excerpt,
    fallback
  );

  const step2Instruction = buildStep2Instruction(targets, requiredAction, advisoryUrl, geminiStep2);

  const summaryPoints = [
    `Affected: ${affectedLabel}`,
    `Fixed in: ${fixedLabel}`,
    `Severity: ${severity}${isKev ? " • Actively exploited (CISA KEV)" : ""}`,
  ];

  return { advisorySummary, summaryPoints, step2Instruction };
}

function buildPlatformSteps(
  platform: PlatformType,
  id: string,
  advisoryUrl: string,
  targets: AffectedTarget[],
  requiredAction: string | null,
  step1Details?: { advisorySummary: string; summaryPoints: string[]; step2Instruction: string }
): RemediationStep[] {
  const step2Text =
    step1Details?.step2Instruction ||
    buildStep2Instruction(targets, requiredAction, advisoryUrl, null);

  if (platform === "linux") {
    const firstPkg = targets.find((t) => t.packageName);
    const pkgLabel = firstPkg?.packageName
      ? `${firstPkg.packageName}${firstPkg.fixedVersion ? ` (${firstPkg.fixedVersion})` : ""}`
      : "affected packages";
    return [
      {
        step: 1,
        title: "Review Linux distro advisory",
        instruction: `Check the fixed package version for your distribution (${pkgLabel}).`,
        advisorySummary: step1Details?.advisorySummary,
        summaryPoints: step1Details?.summaryPoints,
        link: { label: `View Advisory (${id})`, url: advisoryUrl },
      },
      {
        step: 2,
        title: `Upgrade ${firstPkg?.packageName || "affected package"} via package manager`,
        instruction: step2Text,
      },
      {
        step: 3,
        title: "Restart affected services or kernel",
        instruction: `Restart services using the updated library (or reboot if a kernel/glibc update was applied) and re-scan.`,
      },
    ];
  }

  if (platform === "network") {
    return [
      {
        step: 1,
        title: "Check running device firmware & exposure",
        instruction: requiredAction
          ? `${requiredAction} Check your device's current OS/firmware version against the vendor PSIRT.`
          : `Connect to the device CLI and check your running firmware/OS version against the vendor security advisory.`,
        advisorySummary: step1Details?.advisorySummary,
        summaryPoints: step1Details?.summaryPoints,
        link: { label: `Open Vendor PSIRT (${id})`, url: advisoryUrl },
      },
      {
        step: 2,
        title: "Apply vendor firmware update or configuration mitigation",
        instruction: step2Text,
      },
      {
        step: 3,
        title: "Install, reboot & re-scan",
        instruction: `Stage and install the firmware or configuration change during your maintenance window, reboot if required, and verify with your network scanner.`,
      },
    ];
  }

  return [
    {
      step: 1,
      title: "Open the official vendor advisory",
      instruction: requiredAction || "Review the affected versions and remediation details listed in the official advisory.",
      advisorySummary: step1Details?.advisorySummary,
      summaryPoints: step1Details?.summaryPoints,
      link: { label: `View Advisory for ${id}`, url: advisoryUrl },
    },
    {
      step: 2,
      title: "Apply the vendor fix or configuration change",
      instruction: step2Text,
    },
    {
      step: 3,
      title: "Restart affected services & verify",
      instruction: `Restart the device or application and confirm the installed version or setting matches the advisory.`,
    },
  ];
}

async function buildAdvisoryCard(advisoryId: string, osFilter: string): Promise<RemediationCard | null> {
  let adv = await queryOne<AdvisoryRecord>("SELECT * FROM advisories WHERE advisory_id = ?", [advisoryId]);
  let mappedCveIds: string[] = [];

  if (!adv) {
    const enriched = await enrichAdvisoryFromExternalFeeds(advisoryId);
    if (!enriched) return null;
    adv = enriched.advisory;
    mappedCveIds = enriched.mappedCves;
  }

  const mapRows = await queryAll<{
    cve_id: string;
    ecosystem: string;
    package_name: string;
    fixed_version: string | null;
  }>(
    "SELECT cve_id, ecosystem, package_name, fixed_version FROM cve_advisory_map WHERE advisory_id = ?",
    [adv.advisory_id]
  );

  const allCveIds = Array.from(new Set([...mappedCveIds, ...mapRows.map((r) => r.cve_id)]));
  const cveSummaries: MappedCveSummary[] = [];
  for (const cid of allCveIds.slice(0, 50)) {
    const c = await queryOne<CveRecord>("SELECT * FROM cves WHERE cve_id = ?", [cid]);
    if (c) {
      cveSummaries.push({
        cveId: c.cve_id,
        title: c.title,
        severity: c.severity,
        cvssScore: c.cvss_score,
        isKev: c.is_kev === 1,
        epssScore: c.epss_score,
      });
    }
  }

  const targets: AffectedTarget[] = mapRows.map((r) => ({
    vendor: null,
    product: null,
    ecosystem: r.ecosystem,
    packageName: r.package_name,
    fixedVersion: r.fixed_version,
    advisoryUrl: adv!.url,
  }));

  const platform: PlatformType = adv.platform || classifyPlatform(advisoryId, adv.title);
  const kevCount = cveSummaries.filter((c) => c.isKev).length;
  const maxCvss = cveSummaries.reduce<number | null>(
    (acc, c) => (c.cvssScore !== null && (acc === null || c.cvssScore > acc) ? c.cvssScore : acc),
    null
  );
  const osList = Array.from(new Set(targets.map((t) => t.ecosystem).filter((x): x is string => Boolean(x))));

  const headline = adv.fixed_summary
    ? `${adv.advisory_id}: ${adv.fixed_summary}`
    : `Apply vendor remediation for ${adv.advisory_id}`;

  const deterministicSummary = `${adv.advisory_id} (${platform}) addresses ${cveSummaries.length || 1} vulnerabilities${kevCount > 0 ? `, including ${kevCount} actively exploited (CISA KEV)` : ""}${osList.length > 0 ? ` affecting ${osList.slice(0, 4).join(", ")}` : ""}.`;

  const { summary, usedGemini } = await simplifyWithGemini(
    {
      advisoryId: adv.advisory_id,
      platform,
      title: adv.title,
      fixedSummary: adv.fixed_summary,
      cveCount: cveSummaries.length,
      osList: osList.slice(0, 6),
    },
    deterministicSummary
  );

  const advTopSeverity = highestSeverity(cveSummaries.map((c) => c.severity));
  const advStep1Details = await buildAdvisorySummaryForStep1(
    platform,
    adv.advisory_id,
    adv.url,
    targets,
    null,
    adv.title,
    advTopSeverity,
    kevCount > 0
  );

  const sysadmin =
    platform === "linux"
      ? buildLinuxSysadminSnippets(targets, adv.advisory_id)
      : platform === "network"
        ? buildNetworkSysadminSnippets(adv.advisory_id, adv.title, adv.url)
        : buildGenericSysadminSnippets(
            adv.advisory_id,
            adv.url,
            platform,
            advStep1Details.step2Instruction,
            targets
          );

  return {
    query: adv.advisory_id,
    lookupType: "advisory",
    platformType: platform,
    osFilter,
    cacheStatus: "MISS",
    generatedBy: usedGemini ? "gemini" : "deterministic",
    headline,
    plainEnglishSummary: summary,
    impactStats: {
      totalCvesResolved: cveSummaries.length || 1,
      activelyExploitedCount: kevCount,
      highestSeverity: advTopSeverity,
      highestCvss: maxCvss,
      epssScore: null,
      rebootRequired: platform === "network",
    },
    osList,
    primaryCatalogUrl: adv.url,
    steps: buildPlatformSteps(platform, adv.advisory_id, adv.url, targets, null, advStep1Details),
    sysadmin,
    affectedTargets: targets.slice(0, 20),
    mappedCves: cveSummaries,
    mappedKbs: [],
    sources: [adv.source.toUpperCase()],
    updatedAt: adv.updated_at,
  };
}

async function buildCveCard(cveId: string, osFilter: string): Promise<RemediationCard | null> {
  let cve = await queryOne<CveRecord>("SELECT * FROM cves WHERE cve_id = ?", [cveId]);
  if (!cve) {
    cve = await enrichCveFromExternalFeeds(cveId);
  }
  if (!cve) return null;

  const osClause = osFilter !== "all" ? "AND m.os_family = ?" : "";
  const params = osFilter !== "all" ? [cveId, osFilter] : [cveId];

  const kbRows = await queryAll<{
    kb_id: string;
    title: string;
    catalog_url: string;
    reboot_required: number;
    is_superseded: number;
    superseded_by: string | null;
    os_family: string;
  }>(
    `SELECT DISTINCT k.kb_id, k.title, k.catalog_url, k.reboot_required, k.is_superseded, k.superseded_by, m.os_family
     FROM cve_kb_map m
     JOIN kbs k ON k.kb_id = m.kb_id
     WHERE m.cve_id = ? ${osClause}`,
    params
  );

  const kbGrouped = new Map<string, MappedKbSummary>();
  const osSet = new Set<string>();
  for (const r of kbRows) {
    osSet.add(r.os_family);
    const activeKbId = r.superseded_by ? await resolveSupersededKb(r.kb_id) : r.kb_id;
    const countRow = await queryOne<{ cnt: number }>(
      "SELECT COUNT(DISTINCT cve_id) AS cnt FROM cve_kb_map WHERE kb_id = ?",
      [activeKbId]
    );
    const existing = kbGrouped.get(activeKbId);
    if (!existing) {
      kbGrouped.set(activeKbId, {
        kbId: activeKbId,
        title: `Microsoft Security Update ${activeKbId}`,
        catalogUrl: `https://www.catalog.update.microsoft.com/Search.aspx?q=${activeKbId}`,
        osList: [r.os_family],
        rebootRequired: r.reboot_required === 1,
        isSuperseded: false,
        supersededBy: null,
        totalCvesResolved: Number(countRow?.cnt ?? 1),
      });
    } else if (!existing.osList.includes(r.os_family)) {
      existing.osList.push(r.os_family);
    }
  }

  const advRows = await queryAll<{
    advisory_id: string;
    ecosystem: string;
    package_name: string;
    fixed_version: string | null;
  }>(
    "SELECT advisory_id, ecosystem, package_name, fixed_version FROM cve_advisory_map WHERE cve_id = ?",
    [cveId]
  );

  const mappedKbs = Array.from(kbGrouped.values());
  const primaryKb = mappedKbs[0] ?? null;
  const advisoryUrl = cve.advisory_url || `https://nvd.nist.gov/vuln/detail/${cveId}`;

  const targets: AffectedTarget[] = advRows.map((r) => ({
    vendor: cve!.vendor,
    product: cve!.product,
    ecosystem: r.ecosystem,
    packageName: r.package_name,
    fixedVersion: r.fixed_version,
    advisoryUrl,
  }));

  for (const t of targets) {
    if (t.ecosystem) osSet.add(t.ecosystem);
  }
  if (osSet.size === 0 && cve.vendor && cve.product) {
    osSet.add(`${cve.vendor} ${cve.product}`);
  }

  const osList = Array.from(osSet);
  const platform: PlatformType = primaryKb
    ? "windows"
    : cve.platform_type || classifyPlatform(cve.vendor, cve.product, cve.title, osList.join(" "));

  const headline = primaryKb
    ? `Install ${primaryKb.kbId} to fix ${cveId}${primaryKb.totalCvesResolved > 1 ? ` (and ${primaryKb.totalCvesResolved - 1} other CVEs)` : ""}`
    : platform === "linux" && targets[0]?.fixedVersion
      ? `Upgrade ${targets[0].packageName} to ${targets[0].fixedVersion} to fix ${cveId}`
      : platform === "network" && (cve.vendor || cve.product)
        ? `Patch ${[cve.vendor, cve.product].filter(Boolean).join(" ")} for ${cveId}`
        : `Apply vendor security update for ${cveId}`;

  const deterministicSummary = primaryKb
    ? `${cveId} (${cve.severity}${cve.is_kev ? ", actively exploited" : ""}) is fixed by Microsoft update ${primaryKb.kbId}. Installing ${primaryKb.kbId} resolves ${primaryKb.totalCvesResolved} total vulnerabilities${osList.length > 0 ? ` across ${osList.join(", ")}` : ""}.`
    : `${cveId} (${cve.severity}${cve.is_kev ? ", actively exploited per CISA KEV" : ""}): ${cve.description.slice(0, 220)}${cve.description.length > 220 ? "..." : ""}`;

  const { summary, usedGemini } = await simplifyWithGemini(
    {
      cveId,
      platform,
      title: cve.title,
      severity: cve.severity,
      cvssScore: cve.cvss_score,
      activelyExploited: cve.is_kev === 1,
      primaryKb: primaryKb?.kbId ?? null,
      totalCvesResolvedByKb: primaryKb?.totalCvesResolved ?? 1,
      affectedTargets: targets.slice(0, 5),
      osList: osList.slice(0, 6),
      rawDescription: cve.description.slice(0, 500),
    },
    deterministicSummary
  );

  const cveStep1Details = primaryKb
    ? null
    : await buildAdvisorySummaryForStep1(
        platform,
        cveId,
        advisoryUrl,
        targets,
        cve.required_action,
        cve.description,
        cve.severity,
        cve.is_kev === 1
      );

  const steps = primaryKb
    ? [
        {
          step: 1,
          title: `Download ${primaryKb.kbId} from Microsoft Update Catalog`,
          instruction: `Open the Microsoft Update Catalog and download ${primaryKb.kbId} for your affected Windows or Windows Server build.`,
          advisorySummary: `${primaryKb.kbId} resolves ${cveId} (${cve.severity}${cve.is_kev ? ", actively exploited" : ""}) along with ${Math.max(0, primaryKb.totalCvesResolved - 1)} other vulnerabilities.`,
          summaryPoints: [
            `Patch ID: ${primaryKb.kbId}`,
            `Affected OS: ${osList.length > 0 ? osList.join(", ") : "Windows / Windows Server"}`,
            `Total CVEs cleared: ${primaryKb.totalCvesResolved}`,
          ],
          link: { label: `Open Microsoft Update Catalog (${primaryKb.kbId})`, url: primaryKb.catalogUrl },
        },
        {
          step: 2,
          title: "Install the security update",
          instruction: `Run the downloaded .msu installer (or deploy via Windows Update / WSUS / Intune).`,
        },
        {
          step: 3,
          title: "Restart & verify",
          instruction: `Reboot the device and confirm ${primaryKb.kbId} is listed in Windows Update history.`,
        },
      ]
    : buildPlatformSteps(platform, cveId, advisoryUrl, targets, cve.required_action, cveStep1Details ?? undefined);

  const sysadmin = primaryKb
    ? buildKbSysadminSnippets(primaryKb.kbId)
    : platform === "linux"
      ? buildLinuxSysadminSnippets(targets, cveId)
      : platform === "network"
        ? buildNetworkSysadminSnippets(cveId, `${cve.vendor ?? ""} ${cve.product ?? ""}`, advisoryUrl)
        : buildGenericSysadminSnippets(
            cveId,
            advisoryUrl,
            platform,
            cveStep1Details?.step2Instruction || buildStep2Instruction(targets, cve.required_action, advisoryUrl, null),
            targets
          );

  const sources = [cve.source.toUpperCase()];
  if (cve.is_kev === 1 && !sources.includes("CISA-KEV")) sources.push("CISA KEV");
  if (cve.epss_score !== null) sources.push("FIRST EPSS");

  return {
    query: cveId,
    lookupType: "cve",
    platformType: platform,
    osFilter,
    cacheStatus: "MISS",
    generatedBy: usedGemini ? "gemini" : "deterministic",
    headline,
    plainEnglishSummary: summary,
    impactStats: {
      totalCvesResolved: primaryKb ? primaryKb.totalCvesResolved : 1,
      activelyExploitedCount: cve.is_kev === 1 ? 1 : 0,
      highestSeverity: cve.severity,
      highestCvss: cve.cvss_score,
      epssScore: cve.epss_score,
      rebootRequired: primaryKb ? primaryKb.rebootRequired : platform === "network",
    },
    osList,
    primaryCatalogUrl: primaryKb ? primaryKb.catalogUrl : advisoryUrl,
    steps,
    sysadmin,
    affectedTargets: targets.slice(0, 20),
    mappedCves: [
      {
        cveId: cve.cve_id,
        title: cve.title,
        severity: cve.severity,
        cvssScore: cve.cvss_score,
        isKev: cve.is_kev === 1,
        epssScore: cve.epss_score,
      },
    ],
    mappedKbs,
    sources,
    updatedAt: cve.updated_at,
  };
}
