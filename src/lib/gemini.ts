/**
 * Optional Gemini simplification layer.
 * Only ever receives verified deterministic facts and rewrites technical prose into plain English.
 * Never invents KB numbers, CVE counts, or URLs.
 */
export async function simplifyWithGemini(
  verifiedFacts: Record<string, unknown>,
  fallbackSummary: string
): Promise<{ summary: string; usedGemini: boolean }> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) {
    return { summary: fallbackSummary, usedGemini: false };
  }

  const prompt = [
    "You are a security translator for non-technical users.",
    "Rewrite the following VERIFIED JSON vulnerability facts into 2 short, plain-English sentences.",
    "STRICT RULES:",
    "- Do NOT invent, guess, or alter any KB numbers, CVE IDs, counts, or URLs.",
    "- Only state numbers and product names present in the JSON.",
    "- Keep it calm, clear, and actionable.",
    "",
    `VERIFIED_FACTS: ${JSON.stringify(verifiedFacts)}`,
  ].join("\n");

  try {
    const res = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${encodeURIComponent(apiKey)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: AbortSignal.timeout(5000),
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: { temperature: 0.1, maxOutputTokens: 160 },
        }),
      }
    );
    if (!res.ok) {
      return { summary: fallbackSummary, usedGemini: false };
    }
    const json = (await res.json()) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    };
    const text = json.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
    if (!text) {
      return { summary: fallbackSummary, usedGemini: false };
    }
    return { summary: text, usedGemini: true };
  } catch {
    return { summary: fallbackSummary, usedGemini: false };
  }
}

/**
 * Distills verified vendor facts + optional vendor advisory page excerpt into a concise Step 1 summary.
 */
export async function summarizeVendorAdvisory(
  verifiedFacts: Record<string, unknown>,
  vendorPageExcerpt: string | null,
  fallbackSummary: string
): Promise<string> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) {
    return fallbackSummary;
  }

  const prompt = [
    "You are summarizing a security vendor advisory page so a user does not have to click the external link unless they want deep technical details.",
    "Write 2 to 3 crisp, plain-English sentences covering: (1) what product/OS is affected, (2) the exact fix, KB, or workaround, and (3) why it matters (severity/exploitation).",
    "STRICT RULES:",
    "- Never invent or alter KB numbers, CVE IDs, version numbers, or URLs.",
    "- Base your summary strictly on VERIFIED_FACTS and VENDOR_PAGE_EXCERPT.",
    "",
    `VERIFIED_FACTS: ${JSON.stringify(verifiedFacts)}`,
    vendorPageExcerpt ? `VENDOR_PAGE_EXCERPT: ${vendorPageExcerpt}` : "",
  ]
    .filter(Boolean)
    .join("\n");

  try {
    const res = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${encodeURIComponent(apiKey)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: AbortSignal.timeout(5000),
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: { temperature: 0.1, maxOutputTokens: 220 },
        }),
      }
    );
    if (!res.ok) return fallbackSummary;
    const json = (await res.json()) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    };
    return json.candidates?.[0]?.content?.parts?.[0]?.text?.trim() || fallbackSummary;
  } catch {
    return fallbackSummary;
  }
}
