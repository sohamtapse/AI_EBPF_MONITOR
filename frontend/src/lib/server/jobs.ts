import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { PATHS, REPO } from "./paths";
import type { Job, JobKind } from "@/lib/types";

/**
 * Background jobs started from the dashboard (scenario suite, overhead runs).
 * One job at a time: both measurements need a quiet machine.  Output goes to
 * logs/jobs/<id>.log; the index survives dev-server reloads and restarts.
 */

interface Registry {
  jobs: Job[];
  pids: Map<string, number>;
}

const INDEX = path.join(PATHS.jobsDir, "index.json");
const g = globalThis as unknown as { __ebpfJobs?: Registry };

function registry(): Registry {
  if (!g.__ebpfJobs) {
    let jobs: Job[] = [];
    try {
      jobs = JSON.parse(fs.readFileSync(INDEX, "utf8")) as Job[];
    } catch {
      /* first run */
    }
    // A job still "running" in the index lost its process with the old server.
    for (const j of jobs) {
      if (j.status === "running") {
        j.status = "stopped";
        j.endedAt = j.endedAt ?? Date.now();
        j.note = "Dashboard restarted while this job was running";
      }
    }
    g.__ebpfJobs = { jobs, pids: new Map() };
  }
  return g.__ebpfJobs;
}

function save() {
  fs.mkdirSync(PATHS.jobsDir, { recursive: true });
  const jobs = registry().jobs.slice(-50);
  fs.writeFileSync(INDEX, JSON.stringify(jobs, null, 2));
}

export function logPath(id: string): string {
  return path.join(PATHS.jobsDir, `${id.replace(/[^a-z0-9-]/gi, "")}.log`);
}

export function listJobs(): Job[] {
  return [...registry().jobs].reverse();
}

export function getJob(id: string): Job | undefined {
  return registry().jobs.find((j) => j.id === id);
}

export function runningJob(): Job | undefined {
  return registry().jobs.find((j) => j.status === "running");
}

export interface StartSpec {
  kind: JobKind;
  title: string;
  cmd: string;
  args: string[];
  note?: string;
}

export function startJob(spec: StartSpec): Job {
  const reg = registry();
  if (runningJob()) throw new Error("Another job is still running");
  fs.mkdirSync(PATHS.jobsDir, { recursive: true });

  const id = `${new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14)}-${spec.kind}`;
  const command = [spec.cmd, ...spec.args].map((a) => (/\s/.test(a) ? `'${a}'` : a)).join(" ");
  const file = logPath(id);
  fs.writeFileSync(file, `$ ${command}\n\n`);
  const fd = fs.openSync(file, "a");

  const child = spawn(spec.cmd, spec.args, {
    cwd: REPO,
    detached: true, // own process group, so stop() can signal the whole tree
    stdio: ["ignore", fd, fd],
    env: { ...process.env, PYTHONUNBUFFERED: "1" },
  });
  fs.closeSync(fd);

  const job: Job = {
    id,
    kind: spec.kind,
    title: spec.title,
    command,
    status: "running",
    startedAt: Date.now(),
    endedAt: null,
    exitCode: null,
    note: spec.note,
  };
  reg.jobs.push(job);
  if (child.pid) reg.pids.set(id, child.pid);
  save();

  const finish = (code: number | null, signal: NodeJS.Signals | null) => {
    if (job.status !== "running") return;
    job.exitCode = code;
    job.endedAt = Date.now();
    job.status = signal ? "stopped" : code === 0 ? "succeeded" : "failed";
    fs.appendFileSync(
      file,
      `\n[dashboard] ${job.status}${code !== null ? ` (exit ${code})` : ""}${signal ? ` by ${signal}` : ""}\n`,
    );
    reg.pids.delete(id);
    save();
  };
  child.on("exit", finish);
  child.on("error", (e) => {
    fs.appendFileSync(file, `\n[dashboard] could not start: ${e.message}\n`);
    finish(127, null);
  });
  return job;
}

export function stopJob(id: string): boolean {
  const pid = registry().pids.get(id);
  if (!pid) return false;
  try {
    process.kill(-pid, "SIGTERM");
  } catch {
    try {
      process.kill(pid, "SIGTERM");
    } catch {
      return false;
    }
  }
  return true;
}
