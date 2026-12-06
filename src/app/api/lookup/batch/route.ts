import { NextResponse } from "next/server";
import { lookupBatch } from "@/lib/remediate";

export async function POST(request: Request) {
  try {
    const body = (await request.json()) as { queries?: unknown; os?: string };
    const rawList = Array.isArray(body.queries)
      ? body.queries.filter((q): q is string => typeof q === "string")
      : [];

    if (rawList.length === 0) {
      return NextResponse.json(
        { error: "Provide at least one CVE, KB, or advisory ID." },
        { status: 400 }
      );
    }

    const cards = await lookupBatch(rawList, body.os ?? "all");
    return NextResponse.json({
      count: cards.length,
      items: cards,
    });
  } catch (err) {
    console.error("Batch lookup error:", err);
    return NextResponse.json({ error: "Failed to process scanner batch lookup." }, { status: 500 });
  }
}
