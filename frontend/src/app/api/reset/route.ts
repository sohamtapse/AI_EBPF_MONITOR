import fs from "node:fs";
import { PATHS } from "@/lib/server/paths";
import { badRequest, rejectCrossSite } from "@/lib/server/guard";
import { findMonitor } from "@/lib/server/system";
import { runningJob } from "@/lib/server/jobs";

/**
 * Clears recorded data: events, LLM verdicts, the live overhead and network snapshots,
 * scenario results and the monitor log.  Overhead benchmark runs are kept,
 * since they take minutes to reproduce.  Refused while anything is writing.
 */
const CLEARED = [
  PATHS.db,
  `${PATHS.db}-wal`,
  `${PATHS.db}-shm`,
  PATHS.triage,
  PATHS.overhead,
  PATHS.netStats,
  PATHS.scenarios,
];

export async function POST(req: Request) {
  const refused = rejectCrossSite(req);
  if (refused) return refused;
  if (findMonitor()) return badRequest("Stop the monitor before resetting", 409);
  if (runningJob()) return badRequest("Wait for the running test to finish", 409);

  const failed: string[] = [];
  for (const p of CLEARED) {
    try {
      fs.rmSync(p, { force: true });
    } catch {
      failed.push(p);
    }
  }
  // Empty the monitor log rather than deleting it, so editors showing it reload as blank
  try {
    if (fs.existsSync(PATHS.monitorLog)) fs.truncateSync(PATHS.monitorLog, 0);
  } catch {
    failed.push(PATHS.monitorLog);
  }
  if (failed.length) return badRequest(`Could not delete: ${failed.join(", ")}`, 500);
  return Response.json({ ok: true });
}
