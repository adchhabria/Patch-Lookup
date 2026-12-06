const PRIVATE_HOST_PATTERNS = [
  /^localhost$/i,
  /^127\./,
  /^10\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^169\.254\./,
  /^0\.0\.0\.0$/,
  /^::1$/,
  /^fc00:/i,
  /^fe80:/i,
  /\.local$/i,
  /\.internal$/i,
];

export function isSafeAdvisoryUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:") return false;
    const host = parsed.hostname.replace(/^\[|\]$/g, "");
    if (!host || PRIVATE_HOST_PATTERNS.some((re) => re.test(host))) return false;
    return true;
  } catch {
    return false;
  }
}

/**
 * Fetches a short, clean text excerpt from a vendor advisory page with SSRF guards and a 3s timeout.
 */
export async function fetchAdvisoryExcerpt(url: string): Promise<string | null> {
  if (!isSafeAdvisoryUrl(url)) return null;

  try {
    const res = await fetch(url, {
      headers: {
        Accept: "text/html,application/xhtml+xml,text/plain",
        "User-Agent": "PatchLookup/1.0 (+https://patch-lookup.vercel.app)",
      },
      redirect: "follow",
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) return null;

    const contentType = res.headers.get("content-type") || "";
    if (!contentType.includes("text/html") && !contentType.includes("text/plain")) {
      return null;
    }

    const raw = await res.text();
    const limited = raw.slice(0, 65536);
    const cleaned = limited
      .replace(/<script[\s\S]*?<\/script>/gi, " ")
      .replace(/<style[\s\S]*?<\/style>/gi, " ")
      .replace(/<noscript[\s\S]*?<\/noscript>/gi, " ")
      .replace(/<[^>]+>/g, " ")
      .replace(/&nbsp;/gi, " ")
      .replace(/&amp;/gi, "&")
      .replace(/&lt;/gi, "<")
      .replace(/&gt;/gi, ">")
      .replace(/\s+/g, " ")
      .trim();

    if (cleaned.length < 80) return null;
    return cleaned.slice(0, 1500);
  } catch {
    return null;
  }
}
