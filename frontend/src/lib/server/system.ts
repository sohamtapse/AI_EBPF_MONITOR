import fs from "node:fs";
import { spawnSync } from "node:child_process";
import { PATHS } from "./paths";
import { readJson } from "./files";

/* ── monitor process ────────────────────────────────────────────── */

function isMonitor(pid: string): boolean {
  try {
    if (!fs.readFileSync(`/proc/${pid}/comm`, "utf8").startsWith("python")) return false;
    return fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").replace(/\0/g, " ").includes("src/monitor.py");
  } catch {
    return false;
  }
}

let monitorCache: { at: number; value: { pid: number; since: number } | null } | null = null;

/**
 * The running monitor.py, if any.  The dashboard is itself watched by the
 * monitor, so this avoids scanning /proc: it checks the pid recorded in
 * overhead.json first and caches the answer for a few seconds.
 */
export function findMonitor(): { pid: number; since: number } | null {
  if (monitorCache && Date.now() - monitorCache.at < 4000) return monitorCache.value;
  const known = [monitorCache?.value?.pid, readJson<{ pid?: number }>(PATHS.overhead)?.pid].filter(Boolean);
  let value: { pid: number; since: number } | null = null;
  for (const pid of known) {
    if (isMonitor(String(pid))) {
      value = { pid: Number(pid), since: fs.statSync(`/proc/${pid}`).ctimeMs };
      break;
    }
  }
  if (!value) value = scanForMonitor();
  monitorCache = { at: Date.now(), value };
  return value;
}

function scanForMonitor(): { pid: number; since: number } | null {
  let entries: string[];
  try {
    entries = fs.readdirSync("/proc");
  } catch {
    return null;
  }
  for (const d of entries) {
    if (!/^\d+$/.test(d) || !isMonitor(d)) continue;
    try {
      return { pid: Number(d), since: fs.statSync(`/proc/${d}`).ctimeMs };
    } catch {
      /* process vanished */
    }
  }
  return null;
}

/* ── sudo ───────────────────────────────────────────────────────── */

let sudoCache: { ok: boolean; at: number } | null = null;

/** Helpers installed by frontend/scripts/setup-sudo.sh, allowed without a password. */
export const MONITOR_START = "/usr/local/sbin/ebpf-monitor-start";
export const MONITOR_STOP = "/usr/local/sbin/ebpf-monitor-stop";

/** True when the start/stop helpers can run through sudo without a password. */
export function sudoAvailable(): boolean {
  if (sudoCache && Date.now() - sudoCache.at < 30_000) return sudoCache.ok;
  const r = spawnSync("sudo", ["-n", "-l", MONITOR_START], { timeout: 3000, stdio: "ignore" });
  sudoCache = { ok: r.status === 0, at: Date.now() };
  return sudoCache.ok;
}

/* ── .env + rules ───────────────────────────────────────────────── */

function parseEnv(): Record<string, string> {
  const out: Record<string, string> = {};
  let text = "";
  try {
    text = fs.readFileSync(PATHS.env, "utf8");
  } catch {
    return out;
  }
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || !line.includes("=")) continue;
    const i = line.indexOf("=");
    const k = line.slice(0, i).trim();
    let v = line.slice(i + 1).split(" #")[0].trim();
    if (v.length >= 2 && (v[0] === '"' || v[0] === "'") && v.at(-1) === v[0]) v = v.slice(1, -1);
    out[k] = v;
  }
  return out;
}

function envVar(...keys: string[]): string | undefined {
  const file = parseEnv();
  for (const k of keys) {
    const v = process.env[k] ?? file[k];
    if (v) return v;
  }
  return undefined;
}

/** Same resolution order and defaults as src/llm_triage.py. Key stays server-side. */
export function llmConfig() {
  return {
    url: envVar("TRIAGE_LLM_URL", "UNSLOTH_BASE_URL") ?? "http://192.168.56.1:8888/v1",
    key: envVar("TRIAGE_LLM_KEY", "UNSLOTH_API_KEY") ?? "",
    model:
      envVar("TRIAGE_LLM_MODEL", "UNSLOTH_MODEL") ??
      "unsloth_Llama-3.2-1B-Instruct__project-ai-ebpf_1792993438",
  };
}

export function scoreThreshold(): number {
  const fromEnv = Number(envVar("TRIAGE_SCORE_THRESHOLD"));
  if (fromEnv) return fromEnv;
  const rules = readJson<{ score_threshold?: number }>(PATHS.rules);
  return rules?.score_threshold ?? 40;
}

/* ── LLM endpoint health ────────────────────────────────────────── */

let llmCache: { at: number; value: { reachable: boolean; loaded: boolean | null; error?: string } } | null =
  null;

export async function llmHealth() {
  if (llmCache && Date.now() - llmCache.at < 15_000) return llmCache.value;
  const { url, key, model } = llmConfig();
  let value: { reachable: boolean; loaded: boolean | null; error?: string };
  try {
    const res = await fetch(`${url.replace(/\/chat\/completions$/, "").replace(/\/$/, "")}/models`, {
      headers: key ? { Authorization: `Bearer ${key}` } : {},
      signal: AbortSignal.timeout(2500),
      cache: "no-store",
    });
    if (!res.ok) {
      value = { reachable: true, loaded: null, error: `HTTP ${res.status}` };
    } else {
      const body = (await res.json()) as { data?: { id: string; loaded?: boolean }[] };
      const m = body.data?.find((x) => x.id === model);
      value = { reachable: true, loaded: m ? (m.loaded ?? null) : false };
    }
  } catch (e) {
    value = { reachable: false, loaded: null, error: e instanceof Error ? e.message : String(e) };
  }
  llmCache = { at: Date.now(), value };
  return value;
}
