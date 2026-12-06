import { NextResponse } from "next/server";
import { queryAll } from "@/lib/db";

export async function GET() {
  try {
    const topKbs = await queryAll<{ kb_id: string; cve_count: number }>(
      `SELECT kb_id, COUNT(DISTINCT cve_id) AS cve_count
       FROM cve_kb_map
       GROUP BY kb_id
       ORDER BY cve_count DESC
       LIMIT 4`
    );

    const topKevs = await queryAll<{ cve_id: string; title: string }>(
      `SELECT cve_id, title
       FROM cves
       WHERE is_kev = 1
       ORDER BY updated_at DESC
       LIMIT 4`
    );

    return NextResponse.json({
      topKbs: topKbs.map((k) => ({ id: k.kb_id, cveCount: Number(k.cve_count) })),
      topKevs: topKevs.map((c) => ({ id: c.cve_id, title: c.title })),
    });
  } catch (err) {
    console.error("Trending error:", err);
    return NextResponse.json({ topKbs: [], topKevs: [] });
  }
}
