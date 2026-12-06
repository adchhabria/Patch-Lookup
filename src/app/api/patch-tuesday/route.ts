import { NextResponse } from "next/server";
import { queryAll } from "@/lib/db";
import type { PatchTuesdaySummary } from "@/lib/types";

export async function GET() {
  try {
    const rows = await queryAll<{
      bulletin_id: string;
      label: string;
      release_date: string | null;
      total_flaws: number;
      zero_days: number;
      critical_count: number;
      top_kb_id: string | null;
      zero_day_cves_json: string;
    }>(
      `SELECT bulletin_id, label, release_date, total_flaws, zero_days, critical_count, top_kb_id, zero_day_cves_json
       FROM patch_tuesday_history
       ORDER BY COALESCE(release_date, bulletin_id) DESC
       LIMIT 12`
    );

    const history: PatchTuesdaySummary[] = rows.map((r) => ({
      bulletinId: r.bulletin_id,
      label: r.label,
      releaseDate: r.release_date,
      totalFlaws: Number(r.total_flaws),
      zeroDays: Number(r.zero_days),
      criticalCount: Number(r.critical_count),
      topKbId: r.top_kb_id,
      zeroDayCves: JSON.parse(r.zero_day_cves_json || "[]") as string[],
    }));

    return NextResponse.json({ history });
  } catch (err) {
    console.error("Patch Tuesday history error:", err);
    return NextResponse.json({ history: [] });
  }
}
