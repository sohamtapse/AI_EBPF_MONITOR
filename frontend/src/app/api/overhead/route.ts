import { connection } from "next/server";
import { PATHS } from "@/lib/server/paths";
import { mtime, readJson, readJsonl } from "@/lib/server/files";
import type { OverheadRun, OverheadSnapshot } from "@/lib/types";

export async function GET() {
  await connection(); // read files and SQLite per request, never at build time
  const runs = readJsonl<OverheadRun>(PATHS.overheadRuns);
  const lastOf = (monitored: boolean) => [...runs].reverse().find((r) => r.monitor_running === monitored) ?? null;
  return Response.json({
    snapshot: readJson<OverheadSnapshot>(PATHS.overhead),
    snapshotUpdated: mtime(PATHS.overhead),
    baseline: lastOf(false),
    monitored: lastOf(true),
    runs: runs.length,
  });
}
