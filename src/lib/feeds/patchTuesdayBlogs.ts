export interface BlogMonthlyStats {
  label: string;
  totalVulnerabilities: number | null;
  criticalCount: number | null;
  zeroDays: number | null;
  sourceLabel: string;
}

const MONTH_REGEX =
  /\b(January|February|March|April|May|June|July|August|September|October|November|December)\s+(20\d{2})\b/i;

function stripHtml(raw: string): string {
  return raw.replace(/<[^>]+>/g, " ").replace(/&#\d+;|&[a-z]+;/gi, " ").replace(/\s+/g, " ").trim();
}

/**
 * Extracts total vulnerability count, critical count, and zero-day count from Patch Tuesday blog text.
 */
export function parsePatchTuesdayHeadlineStats(
  rawText: string,
  sourceLabel: string
): BlogMonthlyStats | null {
  const text = stripHtml(rawText);
  const monthMatch = text.match(MONTH_REGEX);
  if (!monthMatch) return null;

  const month = monthMatch[1].charAt(0).toUpperCase() + monthMatch[1].slice(1).toLowerCase();
  const label = `${month} ${monthMatch[2]}`;

  const totalMatch =
    text.match(/(\d[\d,]*)\s+(?:vulnerabilities|flaws|CVEs|security\s+vulnerabilities)/i) ||
    text.match(/(?:patches|fixes|addresses)\s+(\d[\d,]*)\s+(?:vulnerabilities|flaws|bugs)/i);
  const critMatch =
    text.match(/(\d[\d,]*)\s+critical(?:\s+(?:vulnerabilities|flaws|CVEs))?/i) ||
    text.match(/(\d[\d,]*)\s+(?:rated|marked)\s+critical/i);
  const zdMatch = text.match(/(\d+)\s+(?:zero[- ]days?|actively\s+exploited)/i);

  const totalVulnerabilities = totalMatch ? Number.parseInt(totalMatch[1].replace(/,/g, ""), 10) : null;
  const criticalCount = critMatch ? Number.parseInt(critMatch[1].replace(/,/g, ""), 10) : null;
  const zeroDays = zdMatch ? Number.parseInt(zdMatch[1], 10) : null;

  if (totalVulnerabilities === null && criticalCount === null) return null;
  return { label, totalVulnerabilities, criticalCount, zeroDays, sourceLabel };
}

async function fetchQualysStats(resultMap: Map<string, BlogMonthlyStats>): Promise<void> {
  try {
    const res = await fetch(
      "https://blog.qualys.com/wp-json/wp/v2/posts?search=Patch+Tuesday&per_page=15&_fields=title,excerpt",
      {
        headers: { Accept: "application/json", "User-Agent": "PatchLookup/1.0" },
        signal: AbortSignal.timeout(4000),
      }
    );
    if (!res.ok) return;
    const posts = (await res.json()) as Array<{
      title?: { rendered?: string };
      excerpt?: { rendered?: string };
    }>;
    for (const p of posts) {
      const combined = `${p.title?.rendered ?? ""} ${p.excerpt?.rendered ?? ""}`;
      if (!/patch\s+tuesday/i.test(combined)) continue;
      const stats = parsePatchTuesdayHeadlineStats(combined, "Qualys");
      if (stats && !resultMap.has(stats.label)) {
        resultMap.set(stats.label, stats);
      }
    }
  } catch {
    // Graceful fallback to MSRC CVRF
  }
}

async function fetchCrowdStrikeStats(resultMap: Map<string, BlogMonthlyStats>): Promise<void> {
  try {
    const res = await fetch("https://www.crowdstrike.com/en-us/blog/feed/", {
      headers: { Accept: "application/rss+xml, application/xml, text/xml", "User-Agent": "PatchLookup/1.0" },
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) return;
    const xml = await res.text();
    const items = xml.match(/<item>[\s\S]*?<\/item>/gi) ?? [];
    for (const item of items) {
      if (!/patch\s+tuesday/i.test(item)) continue;
      const stats = parsePatchTuesdayHeadlineStats(item, "CrowdStrike");
      if (stats && !resultMap.has(stats.label)) {
        resultMap.set(stats.label, stats);
      }
    }
  } catch {
    // Graceful fallback to MSRC CVRF
  }
}

/**
 * Fetches Patch Tuesday monthly totals from CrowdStrike & Qualys blogs (best-effort, 4s timeout).
 */
export async function fetchBlogPatchTuesdayStats(): Promise<Map<string, BlogMonthlyStats>> {
  const resultMap = new Map<string, BlogMonthlyStats>();
  await Promise.all([fetchCrowdStrikeStats(resultMap), fetchQualysStats(resultMap)]);
  return resultMap;
}
