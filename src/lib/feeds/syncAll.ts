import { execute } from "../db.ts";
import { syncCisaKev } from "./kev.ts";
import { syncMsrcRecentUpdates } from "./msrc.ts";

export async function runFullSync(msrcMonths = 2) {
  const kev = await syncCisaKev();
  const msrc = await syncMsrcRecentUpdates(msrcMonths);
  // Invalidate stale cached cards after fresh feed ingestion
  await execute("DELETE FROM remediation_cache");
  return { kev, msrc, syncedAt: new Date().toISOString() };
}
