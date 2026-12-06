import { runFullSync } from "../src/lib/feeds/syncAll.ts";

const months = Number.parseInt(process.env.MSRC_MONTHS || "2", 10);
console.log(`Starting Patch Lookup sync (MSRC last ${months} months + CISA KEV)...`);

runFullSync(months)
  .then((res) => {
    console.log("Sync complete:", JSON.stringify(res, null, 2));
    process.exit(0);
  })
  .catch((err) => {
    console.error("Sync failed:", err);
    process.exit(1);
  });
