import { execute } from "../db.ts";
import { classifyPlatform } from "./classify.ts";

interface KevEntry {
  cveID: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  shortDescription?: string;
  requiredAction?: string;
  dueDate?: string;
}

export async function syncCisaKev(): Promise<{ count: number }> {
  const res = await fetch(
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    { headers: { Accept: "application/json" } }
  );
  if (!res.ok) {
    throw new Error(`CISA KEV API failed: ${res.status}`);
  }
  const data = (await res.json()) as { vulnerabilities?: KevEntry[] };
  const entries = data.vulnerabilities ?? [];
  const now = new Date().toISOString();

  // ponytail: capped at 500 newest KEVs per sync to stay under serverless 10s-30s execution budgets; increase or paginate for full historical KEV archive.
  const recentEntries = entries.slice(-500);

  for (const item of recentEntries) {
    const cveId = item.cveID?.toUpperCase();
    if (!cveId) continue;
    const vendor = item.vendorProject?.trim() || null;
    const product = item.product?.trim() || null;
    const platform = classifyPlatform(vendor, product, item.vulnerabilityName);
    const title = item.vulnerabilityName || `${vendor ?? ""} ${product ?? ""}`.trim() || cveId;
    const desc = item.shortDescription || title;
    const reqAction = item.requiredAction?.trim() || null;

    await execute(
      `INSERT INTO cves (cve_id, title, description, severity, is_kev, kev_due_date, vendor, product, platform_type, required_action, source, updated_at)
       VALUES (?, ?, ?, 'HIGH', 1, ?, ?, ?, ?, ?, 'cisa-kev', ?)
       ON CONFLICT(cve_id) DO UPDATE SET
         is_kev = 1,
         kev_due_date = COALESCE(excluded.kev_due_date, cves.kev_due_date),
         vendor = COALESCE(excluded.vendor, cves.vendor),
         product = COALESCE(excluded.product, cves.product),
         platform_type = COALESCE(excluded.platform_type, cves.platform_type),
         required_action = COALESCE(excluded.required_action, cves.required_action),
         updated_at = excluded.updated_at`,
      [cveId, title, desc, item.dueDate ?? null, vendor, product, platform, reqAction, now]
    );
  }

  return { count: recentEntries.length };
}
