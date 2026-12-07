import { connection, type NextRequest } from "next/server";
import { queryEvents } from "@/lib/server/db";

export async function GET(req: NextRequest) {
  await connection(); // read files and SQLite per request, never at build time
  const s = req.nextUrl.searchParams;
  const types = (s.get("types") ?? "").split(",").filter(Boolean);
  const pid = Number(s.get("pid")) || undefined;
  const before = Number(s.get("before")) || undefined;
  const limit = Number(s.get("limit")) || 200;
  const q = (s.get("q") ?? "").trim().slice(0, 200) || undefined;
  try {
    return Response.json({ rows: queryEvents({ types, pid, q, before, limit }) });
  } catch (e) {
    return Response.json({ error: e instanceof Error ? e.message : String(e) }, { status: 500 });
  }
}
