import fs from "node:fs";
import { PATHS } from "./paths";
import { readJsonl } from "./files";
import type { ScenarioDef, ScenarioResult, TriageEntry } from "@/lib/types";

/** LLM score that counts as an alert; same default as tests/evaluate.py. */
export const ALERT_THRESHOLD = 60;

/** Scenario names and labels, read from the `run <name> <label> <fn>` lines of the script. */
export function scenarioDefs(): ScenarioDef[] {
  let text = "";
  try {
    text = fs.readFileSync(PATHS.scenarioScript, "utf8");
  } catch {
    return [];
  }
  const out: ScenarioDef[] = [];
  for (const m of text.matchAll(/^run ([a-z0-9_]+)\s+(malicious|variant|benign)\s+\S+/gm)) {
    out.push({ name: m[1], label: m[2] as ScenarioDef["label"] });
  }
  return out;
}

/** Drop the internal _t field before sending a record to the client. */
export function withoutT<T extends { _t: number }>(r: T): Omit<T, "_t"> {
  const copy: Partial<T> = { ...r };
  delete copy._t;
  return copy as Omit<T, "_t">;
}

export function triageEntries(): (TriageEntry & { _t: number })[] {
  return readJsonl<TriageEntry>(PATHS.triage)
    .map((r) => ({ ...r, _t: Date.parse(r.ts) / 1000 }))
    .filter((r) => Number.isFinite(r._t));
}

/** Join the latest scenario windows with triage records (same rule as evaluate.py). */
export function scenarioResults(): ScenarioResult[] {
  const windows = new Map<string, { start: number; end: number }>();
  for (const w of readJsonl<{ name: string; start: number; end: number }>(PATHS.scenarios)) {
    windows.set(w.name, { start: w.start, end: w.end });
  }
  const triage = triageEntries();
  return scenarioDefs().map((def) => {
    const w = windows.get(def.name);
    const records = w ? triage.filter((r) => r._t >= w.start && r._t <= w.end) : [];
    const llm = records.map((r) => r.llm_score).filter((s): s is number => typeof s === "number");
    const best = records.reduce<TriageEntry | null>(
      (a, r) => ((r.llm_score ?? -1) > (a?.llm_score ?? -1) ? r : a),
      null,
    );
    const maxLlm = llm.length ? Math.max(...llm) : null;
    return {
      ...def,
      start: w?.start ?? null,
      end: w?.end ?? null,
      ran: Boolean(w),
      flagged: records.length > 0,
      maxLocal: records.reduce((m, r) => Math.max(m, r.local_score ?? 0), 0),
      maxLlm,
      category: best?.category ?? "",
      alerted: maxLlm !== null && maxLlm >= ALERT_THRESHOLD,
      calls: records.length,
      records: records.map(withoutT),
    };
  });
}
