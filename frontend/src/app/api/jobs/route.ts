import { connection } from "next/server";
import { PATHS } from "@/lib/server/paths";
import { badRequest, rejectCrossSite } from "@/lib/server/guard";
import { listJobs, runningJob, startJob, type StartSpec } from "@/lib/server/jobs";
import { scenarioDefs } from "@/lib/server/scenarios";
import { findMonitor, sudoAvailable } from "@/lib/server/system";

export async function GET() {
  await connection(); // read files and SQLite per request, never at build time
  return Response.json({ jobs: listJobs(), running: runningJob() ?? null });
}

const SIZES = {
  quick: { execs: 500, files: 2500, connects: 500, repeat: 2 },
  standard: { execs: 1000, files: 5000, connects: 1000, repeat: 3 },
  thorough: { execs: 2000, files: 10000, connects: 2000, repeat: 5 },
} as const;

const EVALUATE = `python3 ${rel(PATHS.evaluateScript)} --triage triage.jsonl --scenarios scenarios.jsonl --csv results.csv`;

function rel(p: string) {
  return p.slice(p.indexOf("/tests/") + 1);
}

export async function POST(req: Request) {
  const refused = rejectCrossSite(req);
  if (refused) return refused;
  if (runningJob()) return badRequest("Another job is still running", 409);

  let body: Record<string, unknown>;
  try {
    body = (await req.json()) as Record<string, unknown>;
  } catch {
    return badRequest("Expected a JSON body");
  }

  let spec: StartSpec;
  switch (body.kind) {
    case "scenarios": {
      const known = new Set(scenarioDefs().map((d) => d.name));
      const names = Array.isArray(body.names) ? body.names.map(String) : [];
      if (!names.length) return badRequest("Pick at least one scenario");
      const unknown = names.filter((n) => !known.has(n));
      if (unknown.length) return badRequest(`Unknown scenario: ${unknown.join(", ")}`);
      const settle = Math.round(Number(body.settle ?? 12));
      if (!(settle >= 3 && settle <= 60)) return badRequest("Settle time must be 3 to 60 s");
      if (!findMonitor()) return badRequest("Start the monitor first, scenarios are judged by it", 409);
      const all = names.length === known.size;
      spec = {
        kind: "scenarios",
        title: all ? "All scenarios" : `${names.length} scenario${names.length > 1 ? "s" : ""}`,
        cmd: "env",
        args: [
          `SETTLE=${settle}`,
          "bash",
          "-c",
          `bash ${rel(PATHS.scenarioScript)} "$@" && ${EVALUATE}`,
          "run_scenarios",
          ...(all ? [] : names),
        ],
      };
      break;
    }
    case "evaluate":
      spec = { kind: "evaluate", title: "Evaluate results", cmd: "bash", args: ["-c", EVALUATE] };
      break;
    case "overhead-run": {
      const label = body.label === "monitored" ? "monitored" : body.label === "baseline" ? "baseline" : null;
      if (!label) return badRequest("Label must be baseline or monitored");
      const size = SIZES[(body.size as keyof typeof SIZES) ?? "standard"];
      if (!size) return badRequest("Size must be quick, standard or thorough");
      const running = Boolean(findMonitor());
      if (label === "baseline" && running) return badRequest("Stop the monitor before a baseline run", 409);
      if (label === "monitored" && !running) return badRequest("Start the monitor before a monitored run", 409);
      const args = [
        rel(PATHS.overheadScript), "run", "--label", label,
        "--execs", String(size.execs), "--files", String(size.files),
        "--connects", String(size.connects), "--repeat", String(size.repeat),
      ];
      const sudo = sudoAvailable();
      spec = {
        kind: "overhead-run",
        title: `Overhead run, ${label}`,
        cmd: sudo ? "sudo" : "python3",
        args: sudo ? ["-n", "python3", ...args] : args,
        note: sudo || label === "baseline" ? undefined : "Ran without root, so per-probe stats were not collected",
      };
      break;
    }
    case "overhead-report":
      spec = {
        kind: "overhead-report",
        title: "Overhead report",
        cmd: "python3",
        args: [rel(PATHS.overheadScript), "report"],
      };
      break;
    default:
      return badRequest("Unknown job kind");
  }

  try {
    return Response.json({ job: startJob(spec) }, { status: 201 });
  } catch (e) {
    return badRequest(e instanceof Error ? e.message : String(e), 409);
  }
}
