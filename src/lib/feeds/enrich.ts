import { execute } from "../db.ts";
import { classifyPlatform } from "./classify.ts";
import { scoreToSeverity } from "./msrc.ts";
import type { AffectedTarget, AdvisoryRecord, CveRecord, PlatformType } from "../types.ts";

export interface OsvAffectedRow {
  ecosystem: string;
  packageName: string;
  fixedVersion: string | null;
}

export interface NvdParsedResult {
  cve_id: string;
  title: string;
  description: string;
  cvss_score: number | null;
  severity: string;
  advisory_url: string;
  vendor: string | null;
  product: string | null;
  platform_type: PlatformType;
  targets: AffectedTarget[];
  source: string;
}

export interface OsvParsedResult {
  id: string;
  aliases: string[];
  title: string;
  description: string;
  advisory_url: string;
  affected: OsvAffectedRow[];
  platform_type: PlatformType;
  source: string;
}

async function fetchEpssScore(cveId: string): Promise<number | null> {
  try {
    const res = await fetch(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cveId)}`, {
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) return null;
    const json = (await res.json()) as { data?: Array<{ epss?: string }> };
    const val = json.data?.[0]?.epss;
    return val ? Number.parseFloat(val) : null;
  } catch {
    return null;
  }
}

export function parseNvdCvePayload(
  cve: Record<string, unknown>,
  fallbackCveId: string
): NvdParsedResult {
  const cveId = typeof cve.id === "string" ? cve.id.toUpperCase() : fallbackCveId;
  const descriptions = (cve.descriptions as Array<{ lang?: string; value?: string }> | undefined) ?? [];
  const desc = descriptions.find((d) => d.lang === "en")?.value ?? descriptions[0]?.value ?? cveId;

  const metrics = cve.metrics as
    | {
        cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
        cvssMetricV30?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
      }
    | undefined;
  const metric = metrics?.cvssMetricV31?.[0]?.cvssData ?? metrics?.cvssMetricV30?.[0]?.cvssData;
  const cvssScore = typeof metric?.baseScore === "number" ? metric.baseScore : null;
  const severity = metric?.baseSeverity?.toUpperCase() || scoreToSeverity(cvssScore);

  const refs = (cve.references as Array<{ url?: string; tags?: string[] }> | undefined) ?? [];
  const preferredRef =
    refs.find((r) => r.tags?.includes("Vendor Advisory") || r.tags?.includes("Patch")) ?? refs[0];
  const advisoryUrl = preferredRef?.url ?? `https://nvd.nist.gov/vuln/detail/${cveId}`;

  const targets: AffectedTarget[] = [];
  const seenTargets = new Set<string>();
  const configs =
    (cve.configurations as Array<{
      nodes?: Array<{
        cpeMatch?: Array<{
          vulnerable?: boolean;
          criteria?: string;
          versionEndExcluding?: string;
          versionEndIncluding?: string;
        }>;
      }>;
    }>) ?? [];

  for (const cfg of configs) {
    for (const node of cfg.nodes ?? []) {
      for (const match of node.cpeMatch ?? []) {
        if (match.vulnerable === false || !match.criteria) continue;
        // CPE 2.3 format: cpe:2.3:part:vendor:product:version:...
        const parts = match.criteria.split(":");
        const vendor = parts[3] && parts[3] !== "*" ? parts[3] : null;
        const product = parts[4] && parts[4] !== "*" ? parts[4] : null;
        const fixedVersion = match.versionEndExcluding
          ? `< ${match.versionEndExcluding} (upgrade to ${match.versionEndExcluding}+)`
          : match.versionEndIncluding
            ? `> ${match.versionEndIncluding}`
            : null;
        const key = `${vendor ?? ""}:${product ?? ""}:${fixedVersion ?? ""}`;
        if ((vendor || product) && !seenTargets.has(key)) {
          seenTargets.add(key);
          targets.push({
            vendor,
            product,
            ecosystem: null,
            packageName: null,
            fixedVersion,
            advisoryUrl,
          });
        }
      }
    }
  }

  const primaryVendor = targets[0]?.vendor ?? null;
  const primaryProduct = targets[0]?.product ?? null;
  const platformType = classifyPlatform(primaryVendor, primaryProduct, desc);

  return {
    cve_id: cveId,
    title: primaryVendor && primaryProduct ? `${primaryVendor} ${primaryProduct} (${cveId})` : cveId,
    description: desc,
    cvss_score: cvssScore,
    severity,
    advisory_url: advisoryUrl,
    vendor: primaryVendor,
    product: primaryProduct,
    platform_type: platformType,
    targets: targets.slice(0, 12),
    source: "nvd",
  };
}

async function fetchNvdCve(cveId: string): Promise<NvdParsedResult | null> {
  try {
    const res = await fetch(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`,
      { signal: AbortSignal.timeout(6000) }
    );
    if (!res.ok) return null;
    const json = (await res.json()) as { vulnerabilities?: Array<{ cve?: Record<string, unknown> }> };
    const cve = json.vulnerabilities?.[0]?.cve;
    return cve ? parseNvdCvePayload(cve, cveId) : null;
  } catch {
    return null;
  }
}

export function parseOsvPayload(json: Record<string, unknown>, fallbackId: string): OsvParsedResult {
  const id = typeof json.id === "string" ? json.id : fallbackId;
  const aliases = ((json.aliases as string[] | undefined) ?? []).map((a) => a.toUpperCase());
  const refs = (json.references as Array<{ type?: string; url?: string }> | undefined) ?? [];
  const advisoryRef = refs.find((r) => r.type === "ADVISORY") ?? refs[0];
  const advisoryUrl = advisoryRef?.url ?? `https://osv.dev/vulnerability/${id}`;

  const affectedRows: OsvAffectedRow[] = [];
  const seen = new Set<string>();
  const affectedList = (json.affected as Array<Record<string, unknown>> | undefined) ?? [];
  for (const item of affectedList) {
    const pkg = item.package as { ecosystem?: string; name?: string } | undefined;
    const ecosystem = pkg?.ecosystem || "Linux / OSS";
    const packageName = pkg?.name || "package";
    const ranges = (item.ranges as Array<{ events?: Array<{ fixed?: string }> }> | undefined) ?? [];
    let fixedVersion: string | null = null;
    for (const r of ranges) {
      const fixedEvt = r.events?.find((e) => typeof e.fixed === "string");
      if (fixedEvt?.fixed) {
        fixedVersion = fixedEvt.fixed;
        break;
      }
    }
    const key = `${ecosystem}:${packageName}:${fixedVersion ?? ""}`;
    if (!seen.has(key)) {
      seen.add(key);
      affectedRows.push({ ecosystem, packageName, fixedVersion });
    }
  }

  const ecosystemsText = affectedRows.map((a) => `${a.ecosystem} ${a.packageName}`).join(" ");
  const summary = typeof json.summary === "string" ? json.summary : "";
  const details = typeof json.details === "string" ? json.details : "";

  return {
    id,
    aliases,
    title: summary || id,
    description: details || summary || id,
    advisory_url: advisoryUrl,
    affected: affectedRows.slice(0, 20),
    platform_type: classifyPlatform(ecosystemsText, summary, id),
    source: "osv",
  };
}

async function fetchOsvVuln(id: string): Promise<OsvParsedResult | null> {
  try {
    const res = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, {
      signal: AbortSignal.timeout(4500),
    });
    if (!res.ok) return null;
    const json = (await res.json()) as Record<string, unknown>;
    return parseOsvPayload(json, id);
  } catch {
    return null;
  }
}

export async function enrichCveFromExternalFeeds(cveId: string): Promise<CveRecord | null> {
  const [nvd, osv, epss] = await Promise.all([
    fetchNvdCve(cveId),
    fetchOsvVuln(cveId),
    fetchEpssScore(cveId),
  ]);

  if (!nvd && !osv) return null;

  const now = new Date().toISOString();
  const platformType =
    nvd?.platform_type && nvd.platform_type !== "unknown" && nvd.platform_type !== "application"
      ? nvd.platform_type
      : osv?.platform_type ?? nvd?.platform_type ?? "unknown";

  const record: CveRecord = {
    cve_id: cveId,
    title: nvd?.title && nvd.title !== cveId ? nvd.title : osv?.title || cveId,
    description: nvd?.description || osv?.description || cveId,
    cvss_score: nvd?.cvss_score ?? null,
    severity: nvd?.severity || "UNKNOWN",
    is_kev: 0,
    kev_due_date: null,
    epss_score: epss,
    advisory_url: nvd?.advisory_url || osv?.advisory_url || `https://nvd.nist.gov/vuln/detail/${cveId}`,
    vendor: nvd?.vendor ?? null,
    product: nvd?.product ?? null,
    platform_type: platformType,
    required_action: null,
    source: nvd && osv ? "nvd+osv" : nvd ? "nvd" : "osv",
    updated_at: now,
  };

  await execute(
    `INSERT INTO cves (cve_id, title, description, cvss_score, severity, is_kev, epss_score, advisory_url, vendor, product, platform_type, source, updated_at)
     VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(cve_id) DO UPDATE SET
       description = CASE WHEN length(excluded.description) > length(cves.description) THEN excluded.description ELSE cves.description END,
       cvss_score = COALESCE(excluded.cvss_score, cves.cvss_score),
       severity = CASE WHEN excluded.severity != 'UNKNOWN' THEN excluded.severity ELSE cves.severity END,
       epss_score = COALESCE(excluded.epss_score, cves.epss_score),
       advisory_url = COALESCE(excluded.advisory_url, cves.advisory_url),
       vendor = COALESCE(excluded.vendor, cves.vendor),
       product = COALESCE(excluded.product, cves.product),
       platform_type = COALESCE(excluded.platform_type, cves.platform_type),
       updated_at = excluded.updated_at`,
    [
      record.cve_id,
      record.title,
      record.description,
      record.cvss_score,
      record.severity,
      record.epss_score,
      record.advisory_url,
      record.vendor,
      record.product,
      record.platform_type,
      record.source,
      record.updated_at,
    ]
  );

  // Persist OSV Linux/OSS package targets and NVD CPE targets into cve_advisory_map
  if (osv) {
    for (const row of osv.affected) {
      await execute(
        `INSERT INTO cve_advisory_map (cve_id, advisory_id, ecosystem, package_name, fixed_version)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(cve_id, advisory_id, ecosystem, package_name) DO UPDATE SET fixed_version = excluded.fixed_version`,
        [cveId, osv.id, row.ecosystem, row.packageName, row.fixedVersion]
      );
    }
  }
  if (nvd) {
    for (const t of nvd.targets) {
      if (!t.vendor && !t.product) continue;
      await execute(
        `INSERT INTO cve_advisory_map (cve_id, advisory_id, ecosystem, package_name, fixed_version)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(cve_id, advisory_id, ecosystem, package_name) DO UPDATE SET fixed_version = excluded.fixed_version`,
        [cveId, `NVD-${cveId}`, t.vendor ?? "vendor", t.product ?? "product", t.fixedVersion]
      );
    }
  }

  return record;
}

/**
 * Enriches a Linux or Network Vendor Advisory ID (e.g., USN-*, DSA-*, RHSA-*, GHSA-*, cisco-sa-*, PAN-SA-*, FG-IR-*).
 */
export async function enrichAdvisoryFromExternalFeeds(
  advisoryId: string
): Promise<{ advisory: AdvisoryRecord; mappedCves: string[]; affected: OsvAffectedRow[] } | null> {
  const osv = await fetchOsvVuln(advisoryId);
  const now = new Date().toISOString();

  if (osv) {
    const advisory: AdvisoryRecord = {
      advisory_id: osv.id,
      platform: osv.platform_type,
      title: osv.title,
      url: osv.advisory_url,
      fixed_summary: osv.affected[0]
        ? `Upgrade ${osv.affected[0].packageName}${osv.affected[0].fixedVersion ? ` to ${osv.affected[0].fixedVersion}` : ""}`
        : null,
      source: "osv",
      updated_at: now,
    };

    await execute(
      `INSERT INTO advisories (advisory_id, platform, title, url, fixed_summary, source, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(advisory_id) DO UPDATE SET
         title = excluded.title,
         url = excluded.url,
         fixed_summary = excluded.fixed_summary,
         updated_at = excluded.updated_at`,
      [advisory.advisory_id, advisory.platform, advisory.title, advisory.url, advisory.fixed_summary, advisory.source, now]
    );

    const cveAliases = osv.aliases.filter((a) => a.startsWith("CVE-"));
    for (const cveId of cveAliases) {
      await execute(
        `INSERT INTO cves (cve_id, title, description, severity, advisory_url, platform_type, source, updated_at)
         VALUES (?, ?, ?, 'HIGH', ?, ?, 'osv', ?)
         ON CONFLICT(cve_id) DO NOTHING`,
        [cveId, osv.title, osv.description, osv.advisory_url, osv.platform_type, now]
      );
      for (const row of osv.affected) {
        await execute(
          `INSERT INTO cve_advisory_map (cve_id, advisory_id, ecosystem, package_name, fixed_version)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(cve_id, advisory_id, ecosystem, package_name) DO NOTHING`,
          [cveId, advisory.advisory_id, row.ecosystem, row.packageName, row.fixedVersion]
        );
      }
    }

    return { advisory, mappedCves: cveAliases, affected: osv.affected };
  }

  // Fallback: NVD keywordSearch for network device advisories (cisco-sa-*, PAN-SA-*, FG-IR-*, JSA*)
  try {
    const res = await fetch(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(advisoryId)}&resultsPerPage=10`,
      { signal: AbortSignal.timeout(6000) }
    );
    if (!res.ok) return null;
    const json = (await res.json()) as { vulnerabilities?: Array<{ cve?: Record<string, unknown> }> };
    const vulns = json.vulnerabilities ?? [];
    if (vulns.length === 0) return null;

    const parsedList = vulns
      .map((v) => (v.cve ? parseNvdCvePayload(v.cve, advisoryId) : null))
      .filter((x): x is NvdParsedResult => x !== null);
    if (parsedList.length === 0) return null;

    const first = parsedList[0];
    const advisory: AdvisoryRecord = {
      advisory_id: advisoryId,
      platform: first.platform_type !== "unknown" ? first.platform_type : classifyPlatform(advisoryId),
      title: `${advisoryId} (${parsedList.length} ${parsedList.length === 1 ? "CVE" : "CVEs"})`,
      url: first.advisory_url,
      fixed_summary: first.targets[0]?.fixedVersion ?? null,
      source: "nvd",
      updated_at: now,
    };

    await execute(
      `INSERT INTO advisories (advisory_id, platform, title, url, fixed_summary, source, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(advisory_id) DO UPDATE SET title = excluded.title, url = excluded.url, updated_at = excluded.updated_at`,
      [advisory.advisory_id, advisory.platform, advisory.title, advisory.url, advisory.fixed_summary, advisory.source, now]
    );

    const mappedCves: string[] = [];
    for (const item of parsedList) {
      mappedCves.push(item.cve_id);
      await execute(
        `INSERT INTO cves (cve_id, title, description, cvss_score, severity, advisory_url, vendor, product, platform_type, source, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'nvd', ?)
         ON CONFLICT(cve_id) DO NOTHING`,
        [
          item.cve_id,
          item.title,
          item.description,
          item.cvss_score,
          item.severity,
          item.advisory_url,
          item.vendor,
          item.product,
          item.platform_type,
          now,
        ]
      );
      await execute(
        `INSERT INTO cve_advisory_map (cve_id, advisory_id, ecosystem, package_name, fixed_version)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(cve_id, advisory_id, ecosystem, package_name) DO NOTHING`,
        [item.cve_id, advisory.advisory_id, item.vendor ?? "network", item.product ?? advisoryId, item.targets[0]?.fixedVersion ?? null]
      );
    }

    return { advisory, mappedCves, affected: [] };
  } catch {
    return null;
  }
}
