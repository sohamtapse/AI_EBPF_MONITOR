"use client";

import { useEffect, useRef, useState } from "react";
import { Pause, Play } from "lucide-react";
import { JobConsole } from "@/components/JobConsole";
import { Button, ChannelTag, Code, Empty, Input, PageHeader, Panel, Segmented, cx } from "@/components/ui";
import { usePoll } from "@/lib/usePoll";
import { ago, bytes, int } from "@/lib/format";
import { CHANNELS, type LogKind, type LogLine } from "@/lib/types";

interface Resp {
  exists: boolean;
  lines: LogLine[];
  matched?: number;
  size: number;
  modified: number | null;
  path: string;
}

const KINDS: { value: LogKind; label: string }[] = [
  { value: "event", label: "Events" },
  { value: "alert", label: "Alerts" },
  { value: "telemetry", label: "Telemetry" },
  { value: "system", label: "System" },
  { value: "compiler", label: "Compiler" },
];

function MonitorLog() {
  const [kinds, setKinds] = useState<LogKind[]>(["event", "alert", "system"]);
  const [channels, setChannels] = useState<string[]>([]);
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [follow, setFollow] = useState(true);
  const [lines, setLines] = useState<"400" | "1000" | "2000">("400");
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const t = setTimeout(() => setQuery(q.trim()), 300);
    return () => clearTimeout(t);
  }, [q]);

  const p = new URLSearchParams({ kinds: kinds.join(","), lines });
  if (channels.length) p.set("channels", channels.join(","));
  if (query) p.set("q", query);
  const { data, error } = usePoll<Resp>(`/api/logs?${p}`, follow ? 2000 : 0);

  useEffect(() => {
    if (follow && box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [data, follow]);

  const toggleKind = (k: LogKind) => setKinds((ks) => (ks.includes(k) ? ks.filter((x) => x !== k) : [...ks, k]));
  const toggleCh = (c: string) => setChannels((cs) => (cs.includes(c) ? cs.filter((x) => x !== c) : [...cs, c]));

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        {KINDS.map((k) => (
          <button
            key={k.value}
            onClick={() => toggleKind(k.value)}
            aria-pressed={kinds.includes(k.value)}
            className={cx(
              "h-8 rounded-lg border px-3 text-[12px] transition-colors duration-150",
              kinds.includes(k.value) ? "border-line-strong bg-raised text-ink" : "border-line text-ink-3 hover:text-ink-2",
            )}
          >
            {k.label}
          </button>
        ))}
        <span className="mx-1 h-5 w-px bg-line" />
        {CHANNELS.map((c) => (
          <button
            key={c}
            onClick={() => toggleCh(c)}
            aria-pressed={channels.includes(c)}
            className={cx(
              "rounded transition-opacity duration-150",
              channels.length === 0 || channels.includes(c) ? "opacity-100" : "opacity-40 hover:opacity-70",
            )}
          >
            <ChannelTag ch={c} />
          </button>
        ))}
        <span className="mx-1 h-5 w-px bg-line" />
        <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search" aria-label="Search log" className="w-60" />
        <Segmented
          label="Lines"
          value={lines}
          onChange={setLines}
          options={[
            { value: "400", label: "400" },
            { value: "1000", label: "1k" },
            { value: "2000", label: "2k" },
          ]}
        />
        <Button size="sm" onClick={() => setFollow((f) => !f)} className="ml-auto">
          {follow ? <Pause size={14} strokeWidth={1.5} /> : <Play size={14} strokeWidth={1.5} />}
          {follow ? "Pause" : "Follow"}
        </Button>
      </div>

      <Panel
        title={data?.path ?? "logs/monitor.log"}
        meta={
          data?.exists
            ? `${bytes(data.size)} · written ${ago(data.modified)} · ${int(data.matched ?? 0)} lines match, last ${int(data.lines.length)} shown`
            : error ?? undefined
        }
        flush
      >
        {data && !data.exists ? (
          <Empty title="No monitor log yet">
            Starting the monitor from Overview writes here. If you start it in a terminal, send its output to the same file:{" "}
            <Code>sudo python3 -u src/monitor.py 2&gt;&amp;1 | tee logs/monitor.log</Code>
          </Empty>
        ) : (
          <div ref={box} className="h-[calc(100vh-260px)] min-h-[420px] overflow-auto bg-sunk py-2 font-mono text-[12px] leading-5">
            {(data?.lines ?? []).map((l) => (
              <div
                key={l.n}
                className={cx(
                  "flex gap-3 px-5 hover:bg-card",
                  l.kind === "alert" && "bg-neg-soft text-ink",
                  l.kind === "compiler" && "text-ink-3",
                  l.kind === "telemetry" && "text-ink-2",
                )}
              >
                <span className="tabular w-16 shrink-0 text-ink-3">{l.time ?? ""}</span>
                {l.kind === "event" ? <ChannelTag ch={l.channel === "NET_TCP" ? "NET_TCP" : (l.channel ?? "")} /> : <span className="w-[52px] shrink-0" />}
                <span className={cx("min-w-0 break-all whitespace-pre-wrap", l.kind === "event" && "text-ink-2", l.kind === "system" && "text-ink")}>
                  {l.text}
                </span>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </>
  );
}

export default function LogsPage() {
  const [tab, setTab] = useState<"monitor" | "jobs">("monitor");
  return (
    <>
      <PageHeader
        title="Logs"
        meta="Monitor output and the output of every test run started from the dashboard"
        actions={
          <Segmented
            label="Log source"
            value={tab}
            onChange={setTab}
            options={[
              { value: "monitor", label: "Monitor" },
              { value: "jobs", label: "Test runs" },
            ]}
          />
        }
      />
      <div className="enter flex flex-col gap-4 px-8 py-6">
        {tab === "monitor" ? (
          <MonitorLog />
        ) : (
          <JobConsole kinds={["scenarios", "evaluate", "overhead-run", "overhead-report"]} title="Test runs" />
        )}
      </div>
    </>
  );
}
