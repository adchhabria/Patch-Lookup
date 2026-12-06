import { NextResponse } from "next/server";
import { runFullSync } from "@/lib/feeds/syncAll";

export const maxDuration = 60;

async function handleSync(request: Request) {
  const secret = process.env.CRON_SECRET;
  if (secret) {
    const auth = request.headers.get("authorization");
    if (auth !== `Bearer ${secret}`) {
      return NextResponse.json({ error: "Unauthorized: valid CRON_SECRET required." }, { status: 401 });
    }
  }

  try {
    const result = await runFullSync(2);
    return NextResponse.json({ ok: true, ...result });
  } catch (err) {
    console.error("Sync error:", err);
    return NextResponse.json({ ok: false, error: "Sync failed" }, { status: 500 });
  }
}

export async function GET(request: Request) {
  return handleSync(request);
}

export async function POST(request: Request) {
  return handleSync(request);
}
