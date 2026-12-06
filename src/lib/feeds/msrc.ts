import { execute, executeBatch, queryOne } from "../db.ts";
import { fetchBlogPatchTuesdayStats } from "./patchTuesdayBlogs.ts";
import type { PatchTuesdaySummary } from "../types.ts";

export interface ParsedMsrcData {
  cves: Array<{
    cveId: string;
    title: string;
    description: string;
    cvssScore: number | null;
    severity: string;
  }>;
  kbs: Array<{
    kbId: string;
    title: string;
    catalogUrl: string;
    releaseDate: string | null;
    rebootRequired: number;
    supersededBy: string | null;
  }>;
  mappings: Array<{
    cveId: string;
    kbId: string;
    productName: string;
    osFamily: string;
  }>;
  advisoryMappings: Array<{
    cveId: string;
    advisoryId: string;
    ecosystem: string;
    packageName: string;
    fixedVersion: string | null;
  }>;
}

export function normalizeOsFamily(productName: string): string {
  const lower = productName.toLowerCase();
  if (lower.includes("windows 11")) return "Windows 11";
  if (lower.includes("windows 10")) return "Windows 10";
  if (lower.includes("windows server")) return "Windows Server";
  if (lower.includes("microsoft edge")) return "Microsoft Edge";
  if (lower.includes("office") || lower.includes("365")) return "Microsoft 365 / Office";
  return "Other";
}

export function scoreToSeverity(score: number | null): string {
  if (score === null || Number.isNaN(score)) return "UNKNOWN";
  if (score >= 9.0) return "CRITICAL";
  if (score >= 7.0) return "HIGH";
  if (score >= 4.0) return "MEDIUM";
  if (score > 0) return "LOW";
  return "NONE";
}

function extractKbId(raw?: string | null): string | null {
  if (!raw) return null;
  const match = raw.match(/\b(?:KB)?(\d{6,8})\b/i);
  return match ? `KB${match[1]}` : null;
}

function stripHtml(input: string): string {
  return input.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
}

/**
 * Parses an MSRC CVRF v3.0 JSON document into normalized CVEs, KBs, and bi-directional mappings.
 */
export function parseMsrcCvrfDocument(doc: Record<string, unknown>, releaseDate: string | null): ParsedMsrcData {
  const productMap = new Map<string, string>();
  const productTree = doc.ProductTree as { FullProductName?: Array<{ ProductID?: string; Value?: string }> } | undefined;
  for (const p of productTree?.FullProductName ?? []) {
    if (p.ProductID && p.Value) {
      productMap.set(p.ProductID, p.Value);
    }
  }

  const cves: ParsedMsrcData["cves"] = [];
  const kbMap = new Map<string, ParsedMsrcData["kbs"][number]>();
  const mappings: ParsedMsrcData["mappings"] = [];
  const advisoryMappings: ParsedMsrcData["advisoryMappings"] = [];

  const vulns = (doc.Vulnerability as Array<Record<string, unknown>> | undefined) ?? [];
  for (const v of vulns) {
    const cveId = typeof v.CVE === "string" ? v.CVE.toUpperCase() : null;
    if (!cveId || !cveId.startsWith("CVE-")) continue;

    const titleObj = v.Title as { Value?: string } | undefined;
    const title = titleObj?.Value?.trim() || cveId;

    const notes = (v.Notes as Array<{ Type?: number; Title?: string; Value?: string }> | undefined) ?? [];
    const descNote = notes.find((n) => n.Type === 1 || n.Title === "Description") ?? notes[0];
    const description = descNote?.Value ? stripHtml(descNote.Value) : title;

    const scores = (v.CVSSScoreSets as Array<{ BaseScore?: number }> | undefined) ?? [];
    let maxScore: number | null = null;
    for (const s of scores) {
      if (typeof s.BaseScore === "number" && (maxScore === null || s.BaseScore > maxScore)) {
        maxScore = s.BaseScore;
      }
    }

    cves.push({
      cveId,
      title,
      description,
      cvssScore: maxScore,
      severity: scoreToSeverity(maxScore),
    });

    const remediations = (v.Remediations as Array<Record<string, unknown>> | undefined) ?? [];
    for (const rem of remediations) {
      const descVal = (rem.Description as { Value?: string } | undefined)?.Value;
      const urlVal = typeof rem.URL === "string" ? rem.URL : undefined;
      const kbId = extractKbId(descVal) || extractKbId(urlVal);
      if (!kbId) {
        const descText = descVal ? stripHtml(descVal) : "";
        const fixedText = urlVal ? `${descText ? `${descText} ` : ""}${urlVal}`.trim() : descText || null;
        if (descText || urlVal) {
          const pIds = (rem.ProductID as string[] | undefined) ?? [];
          const targets = pIds.length > 0 ? pIds.map((pid) => productMap.get(pid) ?? pid) : ["Microsoft Product"];
          for (const productName of targets.slice(0, 10)) {
            advisoryMappings.push({
              cveId,
              advisoryId: `MSRC-${cveId}`,
              ecosystem: productName,
              packageName: descText || "Vendor Remediation",
              fixedVersion: fixedText,
            });
          }
        }
        continue;
      }

      const supersededBy = extractKbId(typeof rem.Supercedence === "string" ? rem.Supercedence : undefined);
      const restartVal = (rem.RestartRequired as { Value?: string } | undefined)?.Value ?? "";
      const rebootRequired = restartVal.toLowerCase() === "no" ? 0 : 1;

      const existingKb = kbMap.get(kbId);
      if (!existingKb) {
        kbMap.set(kbId, {
          kbId,
          title: `Microsoft Security Update ${kbId}`,
          catalogUrl: `https://www.catalog.update.microsoft.com/Search.aspx?q=${kbId}`,
          releaseDate,
          rebootRequired,
          supersededBy,
        });
      } else if (!existingKb.supersededBy && supersededBy) {
        existingKb.supersededBy = supersededBy;
      }

      const productIds = (rem.ProductID as string[] | undefined) ?? [];
      if (productIds.length === 0) {
        mappings.push({
          cveId,
          kbId,
          productName: "Microsoft Windows",
          osFamily: "Other",
        });
      } else {
        for (const pid of productIds) {
          const productName = productMap.get(pid) ?? pid;
          mappings.push({
            cveId,
            kbId,
            productName,
            osFamily: normalizeOsFamily(productName),
          });
        }
      }
    }
  }

  return { cves, kbs: Array.from(kbMap.values()), mappings, advisoryMappings };
}

const MONTH_NAMES: Record<string, string> = {
  Jan: "January",
  Feb: "February",
  Mar: "March",
  Apr: "April",
  May: "May",
  Jun: "June",
  Jul: "July",
  Aug: "August",
  Sep: "September",
  Oct: "October",
  Nov: "November",
  Dec: "December",
};

export function formatBulletinLabel(bulletinId: string): string {
  const match = bulletinId.match(/^(\d{4})-([A-Za-z]{3})$/);
  if (!match) return bulletinId;
  const [, year, abbr] = match;
  return `${MONTH_NAMES[abbr] ?? abbr} ${year}`;
}

export function extractPatchTuesdaySummary(
  doc: Record<string, unknown>,
  bulletinId: string,
  releaseDate: string | null
): PatchTuesdaySummary {
  const vulns = (doc.Vulnerability as Array<Record<string, unknown>> | undefined) ?? [];
  const seenCves = new Set<string>();
  const zeroDayCves: string[] = [];
  let criticalCount = 0;
  const kbCveMap = new Map<string, Set<string>>();

  for (const v of vulns) {
    const cveId = typeof v.CVE === "string" ? v.CVE.toUpperCase() : null;
    if (!cveId || !cveId.startsWith("CVE-") || seenCves.has(cveId)) continue;
    seenCves.add(cveId);

    const threats =
      (v.Threats as Array<{ Type?: number; Description?: { Value?: string } }> | undefined) ?? [];
    const isExploited = threats.some(
      (t) => t.Type === 1 && /exploited\s*:\s*yes/i.test(t.Description?.Value ?? "")
    );
    if (isExploited) zeroDayCves.push(cveId);

    const hasSeverityThreat = threats.some((t) => t.Type === 3);
    const isCriticalThreat = threats.some(
      (t) => t.Type === 3 && /\bcritical\b/i.test(t.Description?.Value ?? "")
    );
    const scores = (v.CVSSScoreSets as Array<{ BaseScore?: number }> | undefined) ?? [];
    const maxScore = scores.reduce<number | null>(
      (acc, s) => (typeof s.BaseScore === "number" && (acc === null || s.BaseScore > acc) ? s.BaseScore : acc),
      null
    );
    if (isCriticalThreat || (!hasSeverityThreat && maxScore !== null && maxScore >= 9.0)) {
      criticalCount++;
    }

    const rems = (v.Remediations as Array<Record<string, unknown>> | undefined) ?? [];
    for (const rem of rems) {
      const descVal = (rem.Description as { Value?: string } | undefined)?.Value;
      const urlVal = typeof rem.URL === "string" ? rem.URL : undefined;
      const kbId = extractKbId(descVal) || extractKbId(urlVal);
      if (!kbId) continue;
      let set = kbCveMap.get(kbId);
      if (!set) {
        set = new Set<string>();
        kbCveMap.set(kbId, set);
      }
      set.add(cveId);
    }
  }

  let topKbId: string | null = null;
  let topKbCount = 0;
  for (const [kbId, cveSet] of kbCveMap.entries()) {
    if (cveSet.size > topKbCount) {
      topKbCount = cveSet.size;
      topKbId = kbId;
    }
  }

  return {
    bulletinId,
    label: formatBulletinLabel(bulletinId),
    releaseDate,
    totalFlaws: seenCves.size,
    zeroDays: zeroDayCves.length,
    criticalCount,
    topKbId,
    zeroDayCves: zeroDayCves.slice(0, 25),
    sourceLabel: "MSRC",
  };
}

async function upsertPatchTuesdaySummary(summary: PatchTuesdaySummary, now: string): Promise<void> {
  await execute(
    `INSERT INTO patch_tuesday_history (bulletin_id, label, release_date, total_flaws, zero_days, critical_count, top_kb_id, zero_day_cves_json, source_label, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(bulletin_id) DO UPDATE SET
       label = excluded.label,
       release_date = excluded.release_date,
       total_flaws = excluded.total_flaws,
       zero_days = excluded.zero_days,
       critical_count = excluded.critical_count,
       top_kb_id = excluded.top_kb_id,
       zero_day_cves_json = excluded.zero_day_cves_json,
       source_label = excluded.source_label,
       updated_at = excluded.updated_at`,
    [
      summary.bulletinId,
      summary.label,
      summary.releaseDate,
      summary.totalFlaws,
      summary.zeroDays,
      summary.criticalCount,
      summary.topKbId,
      JSON.stringify(summary.zeroDayCves),
      summary.sourceLabel ?? "MSRC",
      now,
    ]
  );
}

export async function syncMsrcRecentUpdates(months = 2): Promise<{ bulletins: number; historyMonths: number; cves: number; kbs: number; mappings: number }> {
  const [updatesRes, blogStats] = await Promise.all([
    fetch("https://api.msrc.microsoft.com/cvrf/v3.0/updates", {
      headers: { Accept: "application/json" },
    }),
    fetchBlogPatchTuesdayStats(),
  ]);
  if (!updatesRes.ok) {
    throw new Error(`MSRC updates API failed: ${updatesRes.status}`);
  }
  const updatesJson = (await updatesRes.json()) as { value?: Array<{ ID: string; CurrentReleaseDate?: string }> };
  const allMonthly = (updatesJson.value ?? []).filter((u) => /^\d{4}-[A-Za-z]{3}$/.test(u.ID));
  const last12 = allMonthly.slice(-12);
  const recentSet = new Set(last12.slice(-months).map((u) => u.ID));

  let totalCves = 0;
  let totalKbs = 0;
  let totalMappings = 0;
  let historyMonths = 0;
  const now = new Date().toISOString();

  for (const update of last12) {
    const isRecent = recentSet.has(update.ID);
    const label = formatBulletinLabel(update.ID);
    const blog = blogStats.get(label);

    if (!isRecent) {
      const existing = await queryOne<{ release_date: string | null }>(
        "SELECT release_date FROM patch_tuesday_history WHERE bulletin_id = ?",
        [update.ID]
      );
      if (existing && existing.release_date === (update.CurrentReleaseDate ?? null)) {
        if (blog) {
          await execute(
            `UPDATE patch_tuesday_history
             SET total_flaws = COALESCE(?, total_flaws),
                 critical_count = COALESCE(?, critical_count),
                 zero_days = COALESCE(?, zero_days),
                 source_label = ?,
                 updated_at = ?
             WHERE bulletin_id = ?`,
            [blog.totalVulnerabilities, blog.criticalCount, blog.zeroDays, blog.sourceLabel, now, update.ID]
          );
        }
        historyMonths++;
        continue;
      }
    }

    const docRes = await fetch(`https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/${update.ID}`, {
      headers: { Accept: "application/json" },
    });
    if (!docRes.ok) continue;
    const doc = (await docRes.json()) as Record<string, unknown>;

    const summary = extractPatchTuesdaySummary(doc, update.ID, update.CurrentReleaseDate ?? null);
    if (blog) {
      if (blog.totalVulnerabilities !== null) summary.totalFlaws = blog.totalVulnerabilities;
      if (blog.criticalCount !== null) summary.criticalCount = blog.criticalCount;
      if (blog.zeroDays !== null) summary.zeroDays = blog.zeroDays;
      summary.sourceLabel = blog.sourceLabel;
    }
    await upsertPatchTuesdaySummary(summary, now);
    historyMonths++;

    if (!isRecent) continue;

    const parsed = parseMsrcCvrfDocument(doc, update.CurrentReleaseDate ?? null);

    const cveById = new Map<string, (string | number | null)[]>();
    for (const cve of parsed.cves) {
      cveById.set(cve.cveId, [cve.cveId, cve.title, cve.description, cve.cvssScore, cve.severity, "msrc", now]);
    }
    await executeBatch(
      `INSERT INTO cves (cve_id, title, description, cvss_score, severity, source, updated_at) VALUES`,
      Array.from(cveById.values()),
      `ON CONFLICT(cve_id) DO UPDATE SET
         title = excluded.title,
         description = excluded.description,
         cvss_score = COALESCE(excluded.cvss_score, cves.cvss_score),
         severity = CASE WHEN excluded.severity != 'UNKNOWN' THEN excluded.severity ELSE cves.severity END,
         updated_at = excluded.updated_at`
    );

    const kbById = new Map<string, (string | number | null)[]>();
    for (const kb of parsed.kbs) {
      kbById.set(kb.kbId, [
        kb.kbId,
        kb.title,
        kb.catalogUrl,
        kb.releaseDate,
        kb.rebootRequired,
        kb.supersededBy ? 1 : 0,
        kb.supersededBy,
      ]);
    }
    await executeBatch(
      `INSERT INTO kbs (kb_id, title, catalog_url, release_date, reboot_required, is_superseded, superseded_by) VALUES`,
      Array.from(kbById.values()),
      `ON CONFLICT(kb_id) DO UPDATE SET
         release_date = COALESCE(excluded.release_date, kbs.release_date),
         superseded_by = COALESCE(excluded.superseded_by, kbs.superseded_by),
         is_superseded = CASE WHEN COALESCE(excluded.superseded_by, kbs.superseded_by) IS NOT NULL THEN 1 ELSE 0 END`
    );

    const mappingRows = parsed.mappings.map((m) => [m.cveId, m.kbId, m.productName, m.osFamily]);
    await executeBatch(
      `INSERT INTO cve_kb_map (cve_id, kb_id, product_name, os_family) VALUES`,
      mappingRows,
      `ON CONFLICT(cve_id, kb_id, product_name) DO NOTHING`
    );

    const advMapRows = parsed.advisoryMappings.map((a) => [
      a.cveId,
      a.advisoryId,
      a.ecosystem,
      a.packageName,
      a.fixedVersion,
    ]);
    await executeBatch(
      `INSERT INTO cve_advisory_map (cve_id, advisory_id, ecosystem, package_name, fixed_version) VALUES`,
      advMapRows,
      `ON CONFLICT(cve_id, advisory_id, ecosystem, package_name) DO UPDATE SET fixed_version = excluded.fixed_version`
    );

    totalCves += parsed.cves.length;
    totalKbs += parsed.kbs.length;
    totalMappings += parsed.mappings.length;
  }

  return { bulletins: recentSet.size, historyMonths, cves: totalCves, kbs: totalKbs, mappings: totalMappings };
}
