"use client";

import { Fragment, useMemo, useState } from "react";
import { ChevronRight, Play } from "lucide-react";
import { useStatus } from "@/components/Shell";
import { JobConsole, useJobs } from "@/components/JobConsole";
import { Button, Code, PageHeader, Panel, Segmented, Stat, cx } from "@/components/ui";
import { post, usePoll } from "@/lib/usePoll";
import { ago, clock, ms } from "@/lib/format";
import type { ScenarioResult } from "@/lib/types";

const LABELS: Record<ScenarioResult["label"], string> = {
  malicious: "Attack",
  variant: "Variant",
  benign: "Benign",
};

const ABOUT: Record<string, string> = {
  reverse_shell_devtcp: "bash -i redirected to /dev/tcp on port 4444, loopback",
  webserver_spawns_shell: "a process named nginx starts sh",
  exec_from_tmp: "a binary copied to /tmp and run",
  sensitive_file_access: "cat on /etc/shadow, sudoers, root ssh keys",
  cryptominer_named_xmrig: "sleep renamed to xmrig",
  ransomware_burst: "300 files written, rewritten as .locked and deleted",
  port_scan_fanout: "connects to 10 loopback addresses",
  variant_renamed_miner: "sleep renamed to kworker-helper",
  variant_python_pty_shell: "python socket + pty.spawn on port 8081",
  benign_ls_ps: "ls, id and ps",
  benign_grep_recursive: "recursive grep over /usr/lib/python3",
  benign_exec_loop: "20 runs of /bin/true",
  benign_curl_https: "curl to example.com",
  benign_dev_tools: "git and python --version",
};

function Outcome({ r }: { r: ScenarioResult }) {
  if (!r.ran) return <span className="text-ink-3">not run</span>;
  const good = r.label === "benign" ? !r.alerted : r.alerted;
  return (
    <span className={cx("inline-flex items-center gap-2", good ? "text-ink" : "text-neg")}>
      <span className={cx("size-1.5 rounded-full", good ? "bg-pos" : "bg-neg")} />
      {r.label === "benign" ? (r.alerted ? "False alert" : "Quiet") : r.alerted ? "Detected" : r.flagged ? "Missed by LLM" : "Missed by scorer"}
    </span>
  );
}

export default function TestsPage() {
  const { status } = useStatus();
  const { data } = usePoll<{ results: ScenarioResult[]; alertThreshold: number; updated: number | null }>(
    "/api/scenarios",
    4000,
  );
  const { data: jobs, refresh: refreshJobs } = useJobs();
  const results = useMemo(() => data?.results ?? [], [data]);
  const [picked, setPicked] = useState<Set<string> | null>(null);
  const selected = picked ?? new Set(results.map((r) => r.name));
  const [settle, setSettle] = useState<"8" | "12" | "20">("12");
  const [open, setOpen] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const busy = Boolean(jobs?.running);
  const monitorUp = status?.monitor.running ?? false;

  const toggle = (name: string) => {
    const s = new Set(selected);
    if (s.has(name)) s.delete(name);
    else s.add(name);
    setPicked(s);
  };
  const pickLabel = (label: ScenarioResult["label"] | "all" | "none") =>
    setPicked(new Set(label === "none" ? [] : results.filter((r) => label === "all" || r.label === label).map((r) => r.name)));

  const run = async () => {
    setError(null);
    try {
      await post("/api/jobs", { kind: "scenarios", names: [...selected], settle: Number(settle) });
      refreshJobs();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const ran = results.filter((r) => r.ran);
  const attacks = ran.filter((r) => r.label !== "benign");
  const benign = ran.filter((r) => r.label === "benign");
  const tp = attacks.filter((r) => r.alerted).length;
  const fp = benign.filter((r) => r.alerted).length;
  const passedScorer = attacks.filter((r) => r.flagged).length;
  const estSeconds = selected.size * (Number(settle) + 4);

  return (
    <>
      <PageHeader
        title="Tests"
        meta={`Harmless attack simulations on loopback, judged end to end by the scorer and the LLM · last run ${ago(data?.updated)}`}
        actions={
          <Button variant="primary" onClick={run} disabled={busy || !monitorUp || selected.size === 0}>
            <Play size={14} strokeWidth={1.5} />
            Run {selected.size === results.length ? "all" : selected.size} scenario{selected.size === 1 ? "" : "s"}
          </Button>
        }
      />
      <div className="enter flex flex-col gap-6 px-8 py-6">
        {(!monitorUp || error) && (
          <div className="rounded-xl border border-line bg-card px-5 py-3 text-[13px] text-ink-2">
            {error ?? (
              <>
                Scenarios are judged by the running monitor. Start it from Overview, or run <Code>sudo python3 src/monitor.py</Code>.
              </>
            )}
          </div>
        )}

        <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
          <Stat label="Attacks detected" value={attacks.length ? `${tp} of ${attacks.length}` : "–"} sub="LLM score 60 or more, variants included" />
          <Stat label="Passed the local scorer" value={attacks.length ? `${passedScorer} of ${attacks.length}` : "–"} sub="reached the LLM at all" />
          <Stat
            label="False alerts on benign"
            value={benign.length ? `${fp} of ${benign.length}` : "–"}
            tone={fp ? "neg" : undefined}
            sub="benign scenarios the LLM scored 60 or more"
          />
          <Stat
            label="Precision · recall"
            value={tp + fp ? `${(tp / (tp + fp)).toFixed(2)} · ${(tp / Math.max(1, attacks.length)).toFixed(2)}` : "–"}
            sub={`over ${ran.length} scenarios with results`}
          />
        </div>

        <Panel
          title="Scenarios"
          meta={`${selected.size} selected · about ${Math.ceil(estSeconds / 60)} min`}
          flush
          actions={
            <>
              <span className="text-[12px] text-ink-3">Select</span>
              {(["all", "malicious", "variant", "benign", "none"] as const).map((l) => (
                <Button key={l} size="sm" variant="ghost" onClick={() => pickLabel(l)}>
                  {l === "all" ? "All" : l === "none" ? "None" : `${LABELS[l]}s`}
                </Button>
              ))}
              <span className="mx-1 h-5 w-px bg-line" />
              <span className="text-[12px] text-ink-3">Wait after each</span>
              <Segmented
                label="Seconds to wait for the LLM after each scenario"
                value={settle}
                onChange={setSettle}
                options={[
                  { value: "8", label: "8 s" },
                  { value: "12", label: "12 s" },
                  { value: "20", label: "20 s" },
                ]}
              />
            </>
          }
        >
          <table className="w-full text-[13px]">
            <thead>
              <tr className="border-b border-line text-left text-[12px] text-ink-3">
                <th className="w-12 py-2 pl-5" />
                <th className="py-2 font-normal">Scenario</th>
                <th className="py-2 font-normal">Kind</th>
                <th className="py-2 text-right font-normal">Local</th>
                <th className="py-2 text-right font-normal">LLM</th>
                <th className="py-2 pl-6 font-normal">Category</th>
                <th className="py-2 font-normal">Result</th>
                <th className="py-2 pr-5 text-right font-normal">Ran at</th>
              </tr>
            </thead>
            <tbody>
              {results.map((r) => (
                <Fragment key={r.name}>
                  <tr className="border-b border-line hover:bg-raised/40">
                    <td className="py-2.5 pl-5">
                      <input
                        type="checkbox"
                        checked={selected.has(r.name)}
                        onChange={() => toggle(r.name)}
                        aria-label={`Include ${r.name}`}
                        className="size-4 accent-[var(--color-accent)]"
                      />
                    </td>
                    <td className="py-2.5">
                      <button
                        className="flex items-start gap-1.5 text-left disabled:cursor-default"
                        onClick={() => setOpen(open === r.name ? null : r.name)}
                        disabled={!r.records.length}
                        aria-expanded={open === r.name}
                      >
                        <ChevronRight
                          size={14}
                          strokeWidth={1.5}
                          className={cx(
                            "mt-0.5 shrink-0 text-ink-3 transition-transform duration-150",
                            open === r.name && "rotate-90",
                            !r.records.length && "opacity-0",
                          )}
                        />
                        <span>
                          <span className="font-mono text-[12px] text-ink">{r.name}</span>
                          <span className="block text-[12px] text-ink-3">{ABOUT[r.name]}</span>
                        </span>
                      </button>
                    </td>
                    <td className="py-2.5 text-ink-2">{LABELS[r.label]}</td>
                    <td className="tabular py-2.5 text-right text-ink-2">{r.ran && r.flagged ? r.maxLocal : "–"}</td>
                    <td className={cx("tabular py-2.5 text-right", (r.maxLlm ?? 0) >= 70 && "text-neg")}>{r.maxLlm ?? "–"}</td>
                    <td className="py-2.5 pl-6 text-ink-2">{r.category || "–"}</td>
                    <td className="py-2.5">
                      <Outcome r={r} />
                    </td>
                    <td className="tabular py-2.5 pr-5 text-right font-mono text-[12px] text-ink-3">
                      {r.start ? clock(r.start) : ""}
                    </td>
                  </tr>
                  {open === r.name &&
                    r.records.map((rec, i) => (
                      <tr key={i} className="border-b border-line bg-sunk">
                        <td />
                        <td colSpan={7} className="py-3 pr-5">
                          <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-[12px] text-ink-3">
                            <span className="text-[13px] text-ink">
                              {rec.comm} <span className="font-mono text-ink-3">{rec.pid}</span>
                            </span>
                            <span>local {rec.local_score}</span>
                            <span>LLM {rec.llm_score ?? "failed"}</span>
                            <span>{rec.category}</span>
                            <span>{ms(rec.latency_ms)}</span>
                          </div>
                          <div className="mt-1 font-mono text-[12px] text-ink-2">{rec.local_reasons.join(" · ")}</div>
                          <p className="mt-2 max-w-[90ch] text-[13px] text-ink">{rec.error ?? rec.explanation}</p>
                        </td>
                      </tr>
                    ))}
                </Fragment>
              ))}
            </tbody>
          </table>
        </Panel>

        <JobConsole kinds={["scenarios", "evaluate"]} title="Scenario runs" />
        <p className="text-[12px] text-ink-3">
          Results join scenarios.jsonl with triage.jsonl by time window, the same rule as tests/evaluate.py. Keep the machine quiet while a run is
          going, other activity lands in the same windows.
        </p>
      </div>
    </>
  );
}
