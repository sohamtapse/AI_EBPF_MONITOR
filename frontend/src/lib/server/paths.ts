import path from "node:path";

/** Repository root: the parent of frontend/, or EBPF_REPO if set. */
export const REPO = process.env.EBPF_REPO
  ? path.resolve(process.env.EBPF_REPO)
  : path.resolve(process.cwd(), "..");

const r = (...p: string[]) => path.join(REPO, ...p);

export const PATHS = {
  db: r("events.db"),
  triage: r("triage.jsonl"),
  overhead: r("overhead.json"),
  netStats: r("net_stats.json"),
  overheadRuns: r("overhead_runs.jsonl"),
  overheadReport: r("overhead_report.md"),
  scenarios: r("scenarios.jsonl"),
  results: r("results.csv"),
  env: r(".env"),
  rules: r("src", "rules.json"),
  scenarioScript: r("tests", "attack_scenarios", "run_scenarios.sh"),
  evaluateScript: r("tests", "evaluate.py"),
  overheadScript: r("tests", "overhead", "measure_overhead.py"),
  monitorScript: r("src", "monitor.py"),
  logsDir: r("logs"),
  monitorLog: r("logs", "monitor.log"),
  jobsDir: r("logs", "jobs"),
};
