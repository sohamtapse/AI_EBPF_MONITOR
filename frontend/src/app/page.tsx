"use client";

import Link from "next/link";
import { useState } from "react";
import { ArrowRight } from "lucide-react";
import { useStatus } from "@/components/Shell";
import { MonitorControl } from "@/components/MonitorControl";
import { ResetControl } from "@/components/ResetControl";
import { TraceChart, type AlertMark } from "@/components/TraceChart";
import { BarRow, ChannelTag, Empty, PageHeader, Panel, Segmented, Stat, channelColor } from "@/components/ui";
import { usePoll } from "@/lib/usePoll";
import { bytes, clock, compact, dateTime, duration, int, ms, pct } from "@/lib/format";
import { CHANNELS, type RateBucket, type TriageEntry } from "@/lib/types";

type Win = "15m" | "1h" | "6h";

interface RateResp {
  live: boolean;
  rate: {
    start: number;
    end: number;
    bucketS: number;
    buckets: RateBucket[];
    totals: Record<string, number>;
    total: number;
    previousTotal: number;
    dbRows: number;
  } | null;
  alerts: AlertMark[];
}

const WIN_LABEL: Record<Win, string> = { "15m": "15 min", "1h": "1 hour", "6h": "6 hours" };

export default function Overview() {
  const { status } = useStatus();
  const [win, setWin] = useState<Win>("15m");
  const { data: rate } = usePoll<RateResp>(`/api/events/rate?window=${win}`, 5000);
  const { data: alerts } = usePoll<{ entries: TriageEntry[]; threshold: number }>("/api/alerts", 5000);

  const r = rate?.rate;
  const snap = status?.snapshotFresh ? status.snapshot : null;
  const entries = alerts?.entries ?? [];
  const ok = entries.filter((e) => !e.error && e.llm_score !== null);
  const high = ok.filter((e) => (e.llm_score ?? 0) >= 70);
  const latencies = ok.map((e) => e.latency_ms ?? 0).sort((a, b) => a - b);
  const p50 = latencies.length ? latencies[Math.floor((latencies.length - 1) / 2)] : null;
  const change = r && r.previousTotal ? ((r.total - r.previousTotal) / r.previousTotal) * 100 : null;
  const lost = snap?.event_loss ? Object.values(snap.event_loss).reduce((a, b) => a + b.lost, 0) : null;
  const received = snap?.event_loss ? Object.values(snap.event_loss).reduce((a, b) => a + b.received, 0) : null;
  const maxCh = Math.max(...CHANNELS.map((c) => r?.totals[c] ?? 0), 1);

  return (
    <>
      <PageHeader
        title="Overview"
        meta={
          r
            ? rate?.live
              ? `Live · last ${WIN_LABEL[win]} · ${compact(r.dbRows)} events recorded`
              : `Monitor stopped · last ${WIN_LABEL[win]} of recording, up to ${clock(r.end)}`
            : "No events recorded yet"
        }
        actions={
          <div className="flex gap-2">
            <ResetControl />
            <MonitorControl />
          </div>
        }
      />

      <div className="enter flex flex-col gap-6 px-8 py-6">
        <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
          <Stat
            label={`Events, last ${WIN_LABEL[win]}`}
            value={r ? int(r.total) : "–"}
            sub={
              change === null
                ? "nothing in the window before"
                : `${change >= 0 ? "+" : ""}${change.toFixed(0)}% vs previous ${WIN_LABEL[win]}`
            }
          />
          <Stat
            label="LLM verdicts at 70 or more"
            value={int(high.length)}
            tone={high.length ? "neg" : undefined}
            sub={`of ${int(ok.length)} verdicts · ${int(entries.length - ok.length)} failed calls`}
          />
          <Stat
            label="LLM verdict, median"
            value={ms(p50)}
            sub={latencies.length ? `p95 ${ms(latencies[Math.floor((latencies.length - 1) * 0.95)])}` : "no calls yet"}
          />
          <Stat
            label="Events dropped by kernel"
            value={received !== null && lost !== null ? pct(received + lost ? (100 * lost) / (received + lost) : 0, 2) : "–"}
            sub={snap ? `${int(lost)} of ${compact((received ?? 0) + (lost ?? 0))} since start` : "available while the monitor runs"}
          />
        </div>

        <div className="grid grid-cols-1 gap-6 2xl:grid-cols-[minmax(0,1fr)_340px]">
          <Panel
            title="Kernel events"
            meta={r ? `per ${r.bucketS} s · LLM lane marks triage calls, red at 70 or more` : undefined}
            actions={
              <Segmented<Win>
                label="Time window"
                value={win}
                onChange={setWin}
                options={[
                  { value: "15m", label: "15m" },
                  { value: "1h", label: "1h" },
                  { value: "6h", label: "6h" },
                ]}
              />
            }
          >
            {r ? (
              <TraceChart buckets={r.buckets} bucketS={r.bucketS} alerts={rate?.alerts ?? []} />
            ) : (
              <Empty title="No events in events.db">
                Start the monitor and the trace fills in within a few seconds.
              </Empty>
            )}
          </Panel>

          <Panel title="By channel" meta={r ? `${int(r.total)} events` : undefined}>
            {CHANNELS.map((c) => (
              <BarRow
                key={c}
                label={
                  <span className="flex items-center gap-3">
                    <ChannelTag ch={c} />
                    <span className="text-ink-2">
                      {{ EXEC: "process starts", OPEN: "file opens", NET_TCP: "TCP connects", FORK: "forks", EXIT: "exits" }[c]}
                    </span>
                  </span>
                }
                value={r?.totals[c] ?? 0}
                max={maxCh}
                display={int(r?.totals[c] ?? 0)}
                color={channelColor(c)}
              />
            ))}
          </Panel>
        </div>

        <div className="grid grid-cols-1 gap-6 2xl:grid-cols-[minmax(0,1fr)_340px]">
          <Panel
            title="Latest LLM verdicts"
            flush
            actions={
              <Link href="/alerts" className="inline-flex items-center gap-1 text-[13px] text-ink-2 hover:text-ink">
                All alerts <ArrowRight size={14} strokeWidth={1.5} />
              </Link>
            }
          >
            {entries.length === 0 ? (
              <Empty title="No windows sent to the LLM yet">
                The local scorer sends a process to the model once it scores {alerts?.threshold ?? 40} or more.
              </Empty>
            ) : (
              <table className="w-full text-[13px]">
                <thead>
                  <tr className="border-b border-line text-left text-[12px] text-ink-3">
                    <th className="px-5 py-2 font-normal">Time</th>
                    <th className="py-2 font-normal">Process</th>
                    <th className="py-2 text-right font-normal">Local</th>
                    <th className="py-2 text-right font-normal">LLM</th>
                    <th className="py-2 pl-6 font-normal">Category</th>
                    <th className="px-5 py-2 font-normal">Trigger</th>
                  </tr>
                </thead>
                <tbody>
                  {entries.slice(0, 6).map((e, i) => (
                    <tr key={i} className="border-b border-line last:border-0">
                      <td className="tabular px-5 py-2.5 font-mono text-[12px] text-ink-3">{dateTime(e.ts)}</td>
                      <td className="py-2.5">
                        {e.comm} <span className="font-mono text-[12px] text-ink-3">{e.pid}</span>
                      </td>
                      <td className="tabular py-2.5 text-right text-ink-2">{e.local_score}</td>
                      <td className={`tabular py-2.5 text-right ${(e.llm_score ?? 0) >= 70 ? "text-neg" : ""}`}>
                        {e.error ? <span className="text-ink-3">failed</span> : e.llm_score}
                      </td>
                      <td className="py-2.5 pl-6 text-ink-2">{e.category ?? "–"}</td>
                      <td className="max-w-[360px] truncate px-5 py-2.5 text-ink-3">{e.local_reasons?.[0]}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Panel>

          <Panel title="Monitor process" meta={snap ? `up ${duration(snap.uptime_s)}` : undefined}>
            {snap ? (
              <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-3 text-[13px]">
                <dt className="text-ink-2">CPU, average</dt>
                <dd className="tabular text-right">{pct(snap.process.cpu_pct_one_core)} of a core</dd>
                <dt className="text-ink-2">Memory</dt>
                <dd className="tabular text-right">{bytes((snap.process.rss_kb ?? 0) * 1024)}</dd>
                <dt className="text-ink-2">Ring buffers</dt>
                <dd className="tabular text-right">{bytes(snap.perf_buffers.bytes_total)}</dd>
                <dt className="text-ink-2">Capture to SQLite, p50</dt>
                <dd className="tabular text-right">{ms(snap.latency.capture_to_stored?.p50_ms)}</dd>
                <dt className="text-ink-2">Capture to SQLite, p95</dt>
                <dd className="tabular text-right">{ms(snap.latency.capture_to_stored?.p95_ms)}</dd>
                <dt className="text-ink-2">Capture to verdict, p50</dt>
                <dd className="tabular text-right">{ms(snap.latency.capture_to_verdict?.p50_ms)}</dd>
              </dl>
            ) : (
              <Empty title="Not running">CPU, memory and pipeline latency appear here every 10 s while the monitor runs.</Empty>
            )}
          </Panel>
        </div>
      </div>
    </>
  );
}
