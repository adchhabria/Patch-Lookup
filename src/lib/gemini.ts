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
 * Distills verified vendor facts + optional vendor advisory page excerpt into a concise Step 1 summary
 * and an optional concrete Step 2 remediation/configuration action.
 */
export async function summarizeVendorAdvisory(
  verifiedFacts: Record<string, unknown>,
  vendorPageExcerpt: string | null,
  fallbackSummary: string
): Promise<{ summary: string; step2Action: string | null }> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) {
    return { summary: fallbackSummary, step2Action: null };
  }

  const prompt = [
    "You are summarizing a security vendor advisory page so a user does not have to click the external link unless they want deep technical details.",
    "Return ONLY valid JSON with two string fields: {\"summary\": \"...\", \"step2Action\": \"...\"}.",
    "- summary: 2 to 3 crisp sentences covering what is affected, the exact fix/workaround, and severity/exploitation.",
    "- step2Action: 1 concrete actionable instruction for Step 2 (e.g., exact product > download/patch URL, exact configuration/registry setting to change, or exact package version to install).",
    "STRICT RULES:",
    "- Never invent or alter KB numbers, CVE IDs, version numbers, or URLs.",
    "- Base your output strictly on VERIFIED_FACTS and VENDOR_PAGE_EXCERPT.",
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
          generationConfig: {
            temperature: 0.1,
            maxOutputTokens: 280,
            responseMimeType: "application/json",
          },
        }),
      }
    );
    if (!res.ok) return { summary: fallbackSummary, step2Action: null };
    const json = (await res.json()) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    };
    const raw = json.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
    if (!raw) return { summary: fallbackSummary, step2Action: null };
    try {
      const parsed = JSON.parse(raw) as { summary?: string; step2Action?: string };
      return {
        summary: parsed.summary?.trim() || fallbackSummary,
        step2Action: parsed.step2Action?.trim() || null,
      };
    } catch {
      return { summary: raw, step2Action: null };
    }
  } catch {
    return { summary: fallbackSummary, step2Action: null };
  }
}
