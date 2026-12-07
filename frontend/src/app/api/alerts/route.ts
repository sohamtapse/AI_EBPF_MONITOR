import { connection } from "next/server";
import { PATHS } from "@/lib/server/paths";
import { mtime } from "@/lib/server/files";
import { triageEntries, withoutT } from "@/lib/server/scenarios";
import { scoreThreshold } from "@/lib/server/system";

export async function GET() {
  await connection(); // read files and SQLite per request, never at build time
  const entries = triageEntries()
    .sort((a, b) => b._t - a._t)
    .map(withoutT);
  return Response.json({ entries, threshold: scoreThreshold(), updated: mtime(PATHS.triage) });
}
