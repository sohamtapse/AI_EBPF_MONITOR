"use client";

import { useEffect, useRef, useState } from "react";
import { Square } from "lucide-react";
import type { Job, JobKind } from "@/lib/types";
import { post, usePoll } from "@/lib/usePoll";
import { ago, duration } from "@/lib/format";
import { Button, Empty, Panel, StatusDot, cx } from "./ui";

export function useJobs() {
  return usePoll<{ jobs: Job[]; running: Job | null }>("/api/jobs", 2000);
}

const STATUS_TEXT: Record<Job["status"], string> = {
  running: "Running",
  succeeded: "Finished",
  failed: "Failed",
  stopped: "Stopped",
};

function JobLog({ job }: { job: Job }) {
  const [text, setText] = useState("");
  const offset = useRef(0);
  const box = useRef<HTMLPreElement>(null);
  const stick = useRef(true);

  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    const pull = async () => {
      try {
        const r = await fetch(`/api/jobs/log?id=${encodeURIComponent(job.id)}&offset=${offset.current}`, { cache: "no-store" });
        const j = (await r.json()) as { text: string; next: number; job: Job };
        if (!alive) return;
        if (j.text) setText((t) => (t + j.text).slice(-400_000));
        offset.current = j.next;
        if (j.job.status === "running" || j.text) timer = setTimeout(pull, 1000);
      } catch {
        if (alive) timer = setTimeout(pull, 3000);
      }
    };
    pull();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [job.id]);

  useEffect(() => {
    const el = box.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [text]);

  return (
    <pre
      ref={box}
      onScroll={(e) => {
        const el = e.currentTarget;
        stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
      }}
      className="h-[360px] overflow-auto bg-sunk px-5 py-4 font-mono text-[12px] leading-5 whitespace-pre-wrap text-ink-2"
    >
      {text || "Waiting for output"}
    </pre>
  );
}

export function JobConsole({ kinds, title = "Run output" }: { kinds: JobKind[]; title?: string }) {
  const { data, refresh } = useJobs();
  const jobs = (data?.jobs ?? []).filter((j) => kinds.includes(j.kind));
  const [picked, setPicked] = useState<string | null>(null);
  const job = jobs.find((j) => j.id === picked) ?? jobs[0] ?? null;
  const [stopping, setStopping] = useState(false);

  const stop = async () => {
    if (!job) return;
    setStopping(true);
    try {
      await post("/api/jobs/stop", { id: job.id });
    } finally {
      setStopping(false);
      refresh();
    }
  };

  return (
    <Panel
      title={title}
      meta={job ? `${job.title} · started ${ago(job.startedAt)}` : undefined}
      flush
      actions={
        job?.status === "running" && (
          <Button size="sm" variant="danger" onClick={stop} disabled={stopping}>
            <Square size={12} strokeWidth={1.5} /> Stop
          </Button>
        )
      }
    >
      {!job ? (
        <Empty title="Nothing has run yet">Output from runs started on this page streams here and is kept in logs/jobs.</Empty>
      ) : (
        <div className="grid grid-cols-[minmax(0,1fr)_220px]">
          <div className="min-w-0 border-r border-line">
            <div className="flex items-center gap-2 border-b border-line px-5 py-2.5 text-[12px]">
              <StatusDot state={job.status === "running" ? "live" : job.status === "failed" ? "bad" : "idle"} />
              <span className="text-ink">{STATUS_TEXT[job.status]}</span>
              {job.exitCode !== null && job.status !== "succeeded" && (
                <span className="font-mono text-ink-3">exit {job.exitCode}</span>
              )}
              {job.endedAt && <span className="text-ink-3">· {duration((job.endedAt - job.startedAt) / 1000)}</span>}
              <span className="ml-auto truncate font-mono text-ink-3" title={job.command}>
                {job.command}
              </span>
            </div>
            {job.note && <div className="border-b border-line px-5 py-2 text-[12px] text-ink-2">{job.note}</div>}
            <JobLog key={job.id} job={job} />
          </div>
          <ol className="max-h-[402px] overflow-auto p-2">
            {jobs.slice(0, 20).map((j) => (
              <li key={j.id}>
                <button
                  onClick={() => setPicked(j.id)}
                  className={cx(
                    "flex w-full flex-col items-start rounded-lg px-3 py-2 text-left transition-colors duration-150",
                    j.id === job.id ? "bg-raised" : "hover:bg-raised/60",
                  )}
                >
                  <span className="flex w-full items-center gap-2 text-[13px]">
                    <StatusDot state={j.status === "running" ? "live" : j.status === "failed" ? "bad" : "idle"} />
                    <span className="truncate">{j.title}</span>
                  </span>
                  <span className="pl-4 text-[12px] text-ink-3">
                    {STATUS_TEXT[j.status]} · {ago(j.startedAt)}
                  </span>
                </button>
              </li>
            ))}
          </ol>
        </div>
      )}
    </Panel>
  );
}
