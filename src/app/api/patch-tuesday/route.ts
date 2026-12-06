import { NextResponse } from "next/server";
import { queryAll } from "@/lib/db";
import type { PatchTuesdaySummary } from "@/lib/types";

const MONTH_NUM: Record<string, number> = {
  Jan: 1, Feb: 2, Mar: 3, Apr: 4, May: 5, Jun: 6,
  Jul: 7, Aug: 8, Sep: 9, Oct: 10, Nov: 11, Dec: 12,
};

function bulletinSortKey(bulletinId: string): number {
  const m = bulletinId.match(/^(\d{4})-([A-Za-z]{3})$/);
  if (!m) return 0;
  return Number.parseInt(m[1], 10) * 100 + (MONTH_NUM[m[2]] ?? 0);
}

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
      source_label: string | null;
    }>(
      `SELECT bulletin_id, label, release_date, total_flaws, zero_days, critical_count, top_kb_id, zero_day_cves_json, source_label
       FROM patch_tuesday_history`
    );

    const history: PatchTuesdaySummary[] = rows
      .sort((a, b) => bulletinSortKey(b.bulletin_id) - bulletinSortKey(a.bulletin_id))
      .slice(0, 12)
      .map((r) => ({
        bulletinId: r.bulletin_id,
        label: r.label,
        releaseDate: r.release_date,
        totalFlaws: Number(r.total_flaws),
        zeroDays: Number(r.zero_days),
        criticalCount: Number(r.critical_count),
        topKbId: r.top_kb_id,
        zeroDayCves: JSON.parse(r.zero_day_cves_json || "[]") as string[],
        sourceLabel: r.source_label ?? "MSRC",
      }));

    return NextResponse.json({ history });
  } catch (err) {
    console.error("Patch Tuesday history error:", err);
    return NextResponse.json({ history: [] });
  }
}
