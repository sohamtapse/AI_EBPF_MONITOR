import { connection, type NextRequest } from "next/server";
import { eventRate } from "@/lib/server/db";
import { findMonitor } from "@/lib/server/system";
import { triageEntries } from "@/lib/server/scenarios";

const WINDOWS: Record<string, [number, number]> = {
  "15m": [900, 10],
  "1h": [3600, 30],
  "6h": [21600, 180],
};

export async function GET(req: NextRequest) {
  await connection(); // read files and SQLite per request, never at build time
  const key = req.nextUrl.searchParams.get("window") ?? "15m";
  const [windowS, bucketS] = WINDOWS[key] ?? WINDOWS["15m"];
  const live = Boolean(findMonitor());
  try {
    const rate = eventRate(windowS, bucketS, !live);
    if (!rate) return Response.json({ rate: null, alerts: [], live });
    const alerts = triageEntries()
      .filter((a) => a._t >= rate.start && a._t <= rate.end)
      .map((a) => ({ t: a._t, comm: a.comm, pid: a.pid, local: a.local_score, llm: a.llm_score, category: a.category }));
    return Response.json({ rate, alerts, live });
  } catch (e) {
    return Response.json({ error: e instanceof Error ? e.message : String(e) }, { status: 500 });
  }
}
