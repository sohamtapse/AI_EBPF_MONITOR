import { connection } from "next/server";
import { PATHS } from "@/lib/server/paths";
import { mtime } from "@/lib/server/files";
import { ALERT_THRESHOLD, scenarioResults } from "@/lib/server/scenarios";

export async function GET() {
  await connection(); // read files and SQLite per request, never at build time
  return Response.json({
    results: scenarioResults(),
    alertThreshold: ALERT_THRESHOLD,
    updated: mtime(PATHS.scenarios),
  });
}
