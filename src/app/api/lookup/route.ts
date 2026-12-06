import { NextResponse } from "next/server";
import { lookupRemediation, parseLookupQuery } from "@/lib/remediate";

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const q = searchParams.get("q") ?? "";
  const os = searchParams.get("os") ?? "all";

  if (!parseLookupQuery(q)) {
    return NextResponse.json(
      {
        error:
          "Enter a valid CVE (CVE-2024-38063), KB (KB5041585), Linux advisory (USN-*, DSA-*, RHSA-*), or network advisory (cisco-sa-*, PAN-SA-*, FG-IR-*).",
      },
      { status: 400 }
    );
  }

  try {
    const card = await lookupRemediation(q, os);
    if (!card) {
      return NextResponse.json(
        { error: `No vulnerability or patch record found for ${q.trim().toUpperCase()}.` },
        { status: 404 }
      );
    }
    return NextResponse.json(card);
  } catch (err) {
    console.error("Lookup error:", err);
    const detail = process.env.NODE_ENV !== "production" && err instanceof Error ? `: ${err.message}` : "";
    return NextResponse.json({ error: `Failed to resolve vulnerability data${detail}.` }, { status: 500 });
  }
}
