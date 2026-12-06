import { NextResponse } from "next/server";
import { runFullSync } from "@/lib/feeds/syncAll";

export async function GET(request: Request) {
  const secret = process.env.CRON_SECRET;
  if (secret) {
    const auth = request.headers.get("authorization");
    if (auth !== `Bearer ${secret}`) {
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }
  }

  try {
    const result = await runFullSync(2);
    return NextResponse.json({ ok: true, ...result });
  } catch (err) {
    console.error("Cron sync error:", err);
    return NextResponse.json({ ok: false, error: "Sync failed" }, { status: 500 });
  }
}
