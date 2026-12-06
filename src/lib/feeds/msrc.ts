import { execute } from "../db.ts";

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
      if (!kbId) continue;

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

  return { cves, kbs: Array.from(kbMap.values()), mappings };
}

export async function syncMsrcRecentUpdates(months = 3): Promise<{ bulletins: number; cves: number; kbs: number; mappings: number }> {
  const updatesRes = await fetch("https://api.msrc.microsoft.com/cvrf/v3.0/updates", {
    headers: { Accept: "application/json" },
  });
  if (!updatesRes.ok) {
    throw new Error(`MSRC updates API failed: ${updatesRes.status}`);
  }
  const updatesJson = (await updatesRes.json()) as { value?: Array<{ ID: string; CurrentReleaseDate?: string }> };
  const recent = (updatesJson.value ?? [])
    .filter((u) => /^\d{4}-[A-Za-z]{3}$/.test(u.ID))
    .slice(-months);

  let totalCves = 0;
  let totalKbs = 0;
  let totalMappings = 0;
  const now = new Date().toISOString();

  for (const update of recent) {
    const docRes = await fetch(`https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/${update.ID}`, {
      headers: { Accept: "application/json" },
    });
    if (!docRes.ok) continue;
    const doc = (await docRes.json()) as Record<string, unknown>;
    const parsed = parseMsrcCvrfDocument(doc, update.CurrentReleaseDate ?? null);

    for (const cve of parsed.cves) {
      await execute(
        `INSERT INTO cves (cve_id, title, description, cvss_score, severity, source, updated_at)
         VALUES (?, ?, ?, ?, ?, 'msrc', ?)
         ON CONFLICT(cve_id) DO UPDATE SET
           title = excluded.title,
           description = excluded.description,
           cvss_score = COALESCE(excluded.cvss_score, cves.cvss_score),
           severity = CASE WHEN excluded.severity != 'UNKNOWN' THEN excluded.severity ELSE cves.severity END,
           updated_at = excluded.updated_at`,
        [cve.cveId, cve.title, cve.description, cve.cvssScore, cve.severity, now]
      );
    }

    for (const kb of parsed.kbs) {
      await execute(
        `INSERT INTO kbs (kb_id, title, catalog_url, release_date, reboot_required, is_superseded, superseded_by)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(kb_id) DO UPDATE SET
           release_date = COALESCE(excluded.release_date, kbs.release_date),
           superseded_by = COALESCE(excluded.superseded_by, kbs.superseded_by),
           is_superseded = CASE WHEN COALESCE(excluded.superseded_by, kbs.superseded_by) IS NOT NULL THEN 1 ELSE 0 END`,
        [kb.kbId, kb.title, kb.catalogUrl, kb.releaseDate, kb.rebootRequired, kb.supersededBy ? 1 : 0, kb.supersededBy]
      );
    }

    for (const m of parsed.mappings) {
      await execute(
        `INSERT INTO cve_kb_map (cve_id, kb_id, product_name, os_family)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(cve_id, kb_id, product_name) DO NOTHING`,
        [m.cveId, m.kbId, m.productName, m.osFamily]
      );
    }

    totalCves += parsed.cves.length;
    totalKbs += parsed.kbs.length;
    totalMappings += parsed.mappings.length;
  }

  return { bulletins: recent.length, cves: totalCves, kbs: totalKbs, mappings: totalMappings };
}
