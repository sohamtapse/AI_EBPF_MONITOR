import { connection } from "next/server";
import os from "node:os";
import { PATHS } from "@/lib/server/paths";
import { exists, mtime, readJson } from "@/lib/server/files";
import { findMonitor, llmConfig, llmHealth, scoreThreshold, sudoAvailable } from "@/lib/server/system";
import type { OverheadSnapshot, Status } from "@/lib/types";

export async function GET() {
  await connection(); // read files and SQLite per request, never at build time
  const monitor = findMonitor();
  const snapshot = readJson<OverheadSnapshot>(PATHS.overhead);
  const { url, model } = llmConfig();
  const health = await llmHealth();
  const files: Status["files"] = {};
  for (const k of ["db", "triage", "overhead", "overheadRuns", "scenarios", "monitorLog"] as const) {
    files[k] = { exists: exists(PATHS[k]), mtime: mtime(PATHS[k]) };
  }
  const body: Status = {
    host: { hostname: os.hostname(), kernel: os.release(), cpus: os.cpus().length },
    monitor: { running: Boolean(monitor), pid: monitor?.pid ?? null, since: monitor?.since ?? null },
    sudo: sudoAvailable(),
    llm: { url: new URL(url).host, model, ...health },
    snapshot,
    snapshotFresh: Boolean(
      monitor && snapshot && snapshot.pid === monitor.pid && Date.now() / 1000 - snapshot.written < 30,
    ),
    files,
    threshold: scoreThreshold(),
  };
  return Response.json(body);
}
