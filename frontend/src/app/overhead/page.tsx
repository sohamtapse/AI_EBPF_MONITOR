"use client";

import { useState } from "react";
import { FileText, Play } from "lucide-react";
import { useStatus } from "@/components/Shell";
import { JobConsole, useJobs } from "@/components/JobConsole";
import { BarRow, Button, Code, Empty, PageHeader, Panel, Segmented, Stat, cx } from "@/components/ui";
import { post, usePoll } from "@/lib/usePoll";
import { ago, bytes, int, ms, num, pct } from "@/lib/format";
import type { OverheadRun, OverheadSnapshot } from "@/lib/types";

type Size = "quick" | "standard" | "thorough";

const WORKLOADS: Record<string, string> = {
  exec: "fork + exec of /bin/true",
  file: "file create, write, reopen, read",
  connect: "TCP connect to loopback",
  sysbench_cpu: "sysbench cpu, pure compute",
};

const STAGES: [string, string][] = [
  ["capture_to_recv", "Kernel capture to userspace"],
  ["recv_to_stored", "Userspace to SQLite"],
  ["capture_to_stored", "Kernel capture to SQLite"],
  ["triage_queue", "Triage queue wait"],
  ["llm_call", "LLM call"],
  ["capture_to_verdict", "Kernel capture to LLM verdict"],
];

const PROBE_LABEL: Record<string, string> = {
  trace_open: "file open · kprobe do_sys_openat2",
  trace_exec: "exec · kretprobe bprm_execve",
  trace_fork: "fork · kprobe kernel_clone",
  trace_exit: "exit · kprobe do_exit",
  trace_tcp_connect: "TCP connect · kprobe tcp_v4_connect",
  tracepoint__net__netif_receive_skb: "packet in · netif_receive_skb",
  tracepoint__net__net_dev_xmit: "packet out · net_dev_xmit",
};

interface Resp {
  snapshot: OverheadSnapshot | null;
  snapshotUpdated: number | null;
  baseline: OverheadRun | null;
  monitored: OverheadRun | null;
  runs: number;
}

export default function OverheadPage() {
  const { status } = useStatus();
  const { data } = usePoll<Resp>("/api/overhead", 5000);
  const { data: jobs, refresh: refreshJobs } = useJobs();
  const [size, setSize] = useState<Size>("standard");
  const [error, setError] = useState<string | null>(null);
  const running = status?.monitor.running ?? false;
  const busy = Boolean(jobs?.running);

  const start = async (body: Record<string, unknown>) => {
    setError(null);
    try {
      await post("/api/jobs", body);
      refreshJobs();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const b = data?.baseline ?? null;
  const m = data?.monitored ?? null;
  const snap = data?.snapshot ?? null;
  const probes = m?.probes ?? [];
  const maxProbe = Math.max(...probes.map((p) => p.run_time_ms), 0);
  const loss = snap?.event_loss ? Object.entries(snap.event_loss) : [];

  return (
    <>
      <PageHeader
        title="Overhead"
        meta="What the monitor costs the host, measured with a stress workload with and without it"
        actions={
          <>
            <Segmented<Size>
              label="Workload size"
              value={size}
              onChange={setSize}
              options={[
                { value: "quick", label: "Quick" },
                { value: "standard", label: "Standard" },
                { value: "thorough", label: "Thorough" },
              ]}
            />
            <Button onClick={() => start({ kind: "overhead-run", label: "baseline", size })} disabled={busy || running}>
              <Play size={14} strokeWidth={1.5} /> Baseline run
            </Button>
            <Button variant="primary" onClick={() => start({ kind: "overhead-run", label: "monitored", size })} disabled={busy || !running}>
              <Play size={14} strokeWidth={1.5} /> Monitored run
            </Button>
            <Button variant="ghost" onClick={() => start({ kind: "overhead-report" })} disabled={busy}>
              <FileText size={14} strokeWidth={1.5} /> Write report
            </Button>
          </>
        }
      />

      <div className="enter flex flex-col gap-6 px-8 py-6">
        <div className="rounded-xl border border-line bg-card px-5 py-3 text-[13px] text-ink-2">
          {error ? (
            <span className="text-neg">{error}</span>
          ) : (
            <>
              Baseline runs need the monitor stopped, monitored runs need it running.{" "}
              {status?.sudo
                ? "Passwordless sudo is available, so per-probe kernel stats are collected."
                : "Per-probe kernel stats need root; without passwordless sudo, run "}
              {!status?.sudo && <Code>sudo python3 tests/overhead/measure_overhead.py run --label monitored</Code>}
              {!status?.sudo && " in a terminal and this page picks the result up."}
            </>
          )}
        </div>

        <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
          <Stat
            label="All probes, share of CPU"
            value={m?.probes_total ? pct(m.probes_total.cpu_pct_all_cores, 2) : "–"}
            tone="accent"
            sub={m?.probes_total ? `${pct(m.probes_total.cpu_pct_one_core, 2)} of one core · ${int(m.probes_total.run_cnt)} runs` : "needs a monitored run as root"}
          />
          <Stat
            label="monitor.py, userspace CPU"
            value={m?.monitor_process ? pct(m.monitor_process.cpu_pct_one_core) : "–"}
            sub={m?.monitor_process ? `of one core during the workload · ${bytes((m.monitor_process.vmrss ?? 0) * 1024)} RSS` : "no monitored run yet"}
          />
          <Stat
            label="Kernel memory"
            value={snap ? bytes(snap.perf_buffers.bytes_total + (m?.kernel_memory ? m.kernel_memory.map_bytes + m.kernel_memory.prog_bytes : 0)) : "–"}
            sub={snap ? `ring buffers ${bytes(snap.perf_buffers.bytes_total)}${m?.kernel_memory ? ` · maps and programs ${bytes(m.kernel_memory.map_bytes + m.kernel_memory.prog_bytes)}` : ""}` : "–"}
          />
          <Stat
            label="Events dropped"
            value={loss.length ? int(loss.reduce((a, [, v]) => a + v.lost, 0)) : "–"}
            tone={loss.some(([, v]) => v.lost > 0) ? "neg" : undefined}
            sub={loss.length ? loss.map(([k, v]) => `${k.replace("_events", "")} ${pct(v.loss_pct, 1)}`).join(" · ") : "from the monitor's last snapshot"}
          />
        </div>

        <div className="grid grid-cols-1 gap-6 2xl:grid-cols-2">
          <Panel
            title="Workload throughput"
            meta={m || b ? `${(m ?? b)!.kernel} · ${(m ?? b)!.ncpu} CPUs · median of ${(m ?? b)!.params.repeat} runs` : undefined}
            flush
          >
            {!b && !m ? (
              <Empty title="No runs yet">Start with a baseline run while the monitor is stopped, then a monitored run.</Empty>
            ) : (
              <table className="w-full text-[13px]">
                <thead>
                  <tr className="border-b border-line text-left text-[12px] text-ink-3">
                    <th className="px-5 py-2 font-normal">Workload</th>
                    <th className="py-2 text-right font-normal">Baseline ops/s</th>
                    <th className="py-2 text-right font-normal">Monitored ops/s</th>
                    <th className="w-40 px-5 py-2 text-right font-normal">Throughput lost</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.keys(WORKLOADS)
                    .filter((k) => b?.workload[k] || m?.workload[k])
                    .map((k) => {
                      const bv = b?.workload[k]?.ops_per_s_median ?? null;
                      const mv = m?.workload[k]?.ops_per_s_median ?? null;
                      const loss = bv && mv ? ((bv - mv) / bv) * 100 : null;
                      return (
                        <tr key={k} className="border-b border-line last:border-0">
                          <td className="px-5 py-3">
                            <div>{k === "sysbench_cpu" ? "cpu" : k}</div>
                            <div className="text-[12px] text-ink-3">{WORKLOADS[k]}</div>
                          </td>
                          <td className="tabular py-3 text-right text-ink-2">{num(bv, 0)}</td>
                          <td className="tabular py-3 text-right text-ink-2">{num(mv, 0)}</td>
                          <td className="px-5 py-3">
                            <div className="tabular text-right">{loss === null ? "–" : `${loss.toFixed(1)}%`}</div>
                            {loss !== null && (
                              <div className="mt-1 h-1 rounded-full bg-raised">
                                <div className="h-1 rounded-full bg-accent" style={{ width: `${Math.min(Math.max(loss, 0), 100)}%` }} />
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                </tbody>
              </table>
            )}
            {(b || m) && (
              <div className="border-t border-line px-5 py-2.5 text-[12px] text-ink-3">
                Baseline {b ? ago(Date.parse(b.ts)) : "missing"} · monitored {m ? ago(Date.parse(m.ts)) : "missing"}. In a VM the numbers move
                between runs, use Thorough for figures you publish.
              </div>
            )}
          </Panel>

          <Panel title="Cost per probe" meta={m?.probes ? `kernel run time during the monitored run, ${m.wall_s} s` : undefined}>
            {probes.length === 0 ? (
              <Empty title="No probe stats">A monitored run as root reads them from the kernel with bpftool.</Empty>
            ) : (
              probes.map((p) => (
                <BarRow
                  key={p.id}
                  label={
                    <span>
                      <span className="font-mono text-[12px]">{p.name.replace("tracepoint__net__", "")}</span>
                      <span className="ml-2 text-ink-3">{PROBE_LABEL[p.name]?.split(" · ")[1] ?? ""}</span>
                    </span>
                  }
                  value={p.run_time_ms}
                  max={maxProbe}
                  color="var(--color-accent)"
                  display={
                    <span>
                      {num(p.avg_ns / 1000, 1)} µs × {int(p.run_cnt)} · <span className="text-ink">{pct(p.cpu_pct_one_core, 2)}</span>
                    </span>
                  }
                />
              ))
            )}
          </Panel>
        </div>

        <div className="grid grid-cols-1 gap-6 2xl:grid-cols-[minmax(0,1fr)_420px]">
          <Panel
            title="Pipeline latency"
            meta={snap ? `monitor pid ${snap.pid} · snapshot ${ago(data?.snapshotUpdated)} · ${int(snap.latency.capture_to_stored?.n ?? 0)} events` : undefined}
            flush
          >
            {!snap ? (
              <Empty title="No snapshot">The monitor writes overhead.json every 10 s and when it stops.</Empty>
            ) : (
              <table className="w-full text-[13px]">
                <thead>
                  <tr className="border-b border-line text-left text-[12px] text-ink-3">
                    <th className="px-5 py-2 font-normal">Stage</th>
                    <th className="py-2 text-right font-normal">Samples</th>
                    <th className="py-2 text-right font-normal">p50</th>
                    <th className="py-2 text-right font-normal">p95</th>
                    <th className="py-2 text-right font-normal">p99</th>
                    <th className="px-5 py-2 text-right font-normal">Max</th>
                  </tr>
                </thead>
                <tbody>
                  {STAGES.map(([k, label]) => {
                    const s = snap.latency[k];
                    const e2e = k === "capture_to_verdict";
                    return (
                      <tr key={k} className={cx("border-b border-line last:border-0", e2e && "bg-raised/40")}>
                        <td className={cx("px-5 py-2.5", e2e ? "font-medium" : "text-ink-2")}>{label}</td>
                        <td className="tabular py-2.5 text-right text-ink-3">{int(s?.n ?? 0)}</td>
                        <td className={cx("tabular py-2.5 text-right", e2e && "text-accent")}>{ms(s?.p50_ms)}</td>
                        <td className="tabular py-2.5 text-right">{ms(s?.p95_ms)}</td>
                        <td className="tabular py-2.5 text-right">{ms(s?.p99_ms)}</td>
                        <td className="tabular px-5 py-2.5 text-right text-ink-3">{ms(s?.max_ms)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </Panel>

          <Panel title="Memory">
            {!snap && !m ? (
              <Empty title="Nothing measured yet" />
            ) : (
              <dl className="grid grid-cols-[1fr_auto] gap-x-6 gap-y-3 text-[13px]">
                {snap &&
                  Object.entries(snap.perf_buffers.buffers).map(([k, v]) => (
                    <div key={k} className="contents">
                      <dt className="text-ink-2">
                        Ring buffer <span className="font-mono text-[12px]">{k}</span>
                        <span className="ml-2 text-ink-3">{v.pages_per_cpu} pages per CPU</span>
                      </dt>
                      <dd className="tabular text-right">{bytes(v.bytes_total)}</dd>
                    </div>
                  ))}
                {m?.kernel_memory && (
                  <>
                    <dt className="text-ink-2">BPF maps</dt>
                    <dd className="tabular text-right">{bytes(m.kernel_memory.map_bytes)}</dd>
                    <dt className="text-ink-2">BPF programs</dt>
                    <dd className="tabular text-right">{bytes(m.kernel_memory.prog_bytes)}</dd>
                  </>
                )}
                {snap?.process.rss_kb !== undefined && (
                  <>
                    <dt className="text-ink-2">monitor.py RSS</dt>
                    <dd className="tabular text-right">
                      {bytes(snap.process.rss_kb * 1024)}
                      <span className="ml-2 text-ink-3">peak {bytes((snap.process.peak_rss_kb ?? 0) * 1024)}</span>
                    </dd>
                  </>
                )}
              </dl>
            )}
          </Panel>
        </div>

        <JobConsole kinds={["overhead-run", "overhead-report"]} title="Overhead runs" />
      </div>
    </>
  );
}
