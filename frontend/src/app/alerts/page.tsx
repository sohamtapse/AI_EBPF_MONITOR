"use client";

import { useMemo, useState } from "react";
import { Empty, Input, PageHeader, Panel, ScoreRule, Segmented, cx } from "@/components/ui";
import { usePoll } from "@/lib/usePoll";
import { ago, dateTime, int, ms } from "@/lib/format";
import type { TriageEntry } from "@/lib/types";

type Filter = "all" | "high" | "split" | "failed";

export default function AlertsPage() {
  const { data } = usePoll<{ entries: TriageEntry[]; threshold: number; updated: number | null }>("/api/alerts", 4000);
  const [filter, setFilter] = useState<Filter>("all");
  const [category, setCategory] = useState("");
  const [q, setQ] = useState("");
  const threshold = data?.threshold ?? 40;
  const entries = useMemo(() => data?.entries ?? [], [data]);

  const categories = useMemo(
    () => [...new Set(entries.map((e) => e.category).filter(Boolean) as string[])].sort(),
    [entries],
  );

  const shown = entries.filter((e) => {
    if (filter === "high" && !((e.llm_score ?? 0) >= 70)) return false;
    // the scorer flagged it but the model waved it through
    if (filter === "split" && !(e.llm_score !== null && e.llm_score < 40)) return false;
    if (filter === "failed" && !e.error) return false;
    if (category && e.category !== category) return false;
    if (q && !`${e.comm} ${e.pid} ${e.local_reasons?.join(" ")} ${e.explanation}`.toLowerCase().includes(q.toLowerCase()))
      return false;
    return true;
  });

  const count = (f: Filter) =>
    entries.filter((e) =>
      f === "high" ? (e.llm_score ?? 0) >= 70 : f === "split" ? e.llm_score !== null && e.llm_score < 40 : f === "failed" ? Boolean(e.error) : true,
    ).length;

  return (
    <>
      <PageHeader
        title="Alerts"
        meta={`Processes the local scorer sent to the LLM (score ${threshold} or more) · updated ${ago(data?.updated)}`}
      />
      <div className="enter flex flex-col gap-4 px-8 py-6">
        <div className="flex flex-wrap items-center gap-2">
          <Segmented<Filter>
            label="Filter alerts"
            value={filter}
            onChange={setFilter}
            options={[
              { value: "all", label: `All ${count("all")}` },
              { value: "high", label: `LLM 70+ ${count("high")}` },
              { value: "split", label: `LLM disagrees ${count("split")}` },
              { value: "failed", label: `Failed calls ${count("failed")}` },
            ]}
          />
          <select
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            aria-label="Category"
            className="h-8 rounded-lg border border-line bg-sunk px-2 text-[13px] text-ink-2"
          >
            <option value="">Any category</option>
            {categories.map((c) => (
              <option key={c}>{c}</option>
            ))}
          </select>
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search" aria-label="Search alerts" className="w-64" />
          <span className="ml-auto flex items-center gap-4 text-[12px] text-ink-3">
            <span className="flex items-center gap-1.5">
              <span className="h-3 w-0.5 rounded-full bg-ink-2" /> local score
            </span>
            <span className="flex items-center gap-1.5">
              <span className="size-2.5 rounded-full bg-ink" /> LLM score
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-2 w-px bg-ink-3" /> threshold {threshold}
            </span>
          </span>
        </div>

        {shown.length === 0 ? (
          <Panel>
            <Empty title={entries.length ? "No alerts match" : "No alerts yet"}>
              {entries.length
                ? "Change the filter or search."
                : "Run the attack scenarios from Tests to produce some, with the monitor and the model running."}
            </Empty>
          </Panel>
        ) : (
          <div className="flex flex-col gap-3">
            {shown.slice(0, 200).map((e, i) => {
              const high = (e.llm_score ?? 0) >= 70;
              return (
                <article
                  key={`${e.ts}-${i}`}
                  className={cx(
                    "grid grid-cols-[200px_minmax(0,1fr)_200px] gap-6 rounded-xl border bg-card px-5 py-4",
                    high ? "border-neg/40" : "border-line",
                  )}
                >
                  <div>
                    <div className="flex items-baseline gap-2">
                      <span className="text-[15px] font-medium">{e.comm}</span>
                      <span className="font-mono text-[12px] text-ink-3">{e.pid}</span>
                    </div>
                    <div className="mt-1 text-[12px] text-ink-3">
                      {dateTime(e.ts)}
                      {e.container_id !== "host" && ` · ${e.container_id}`}
                    </div>
                    <div className="mt-3 flex items-baseline gap-3">
                      <span className={cx("tabular text-[28px] leading-8 font-medium", high && "text-neg", e.error && "text-ink-3")}>
                        {e.error ? "–" : e.llm_score}
                      </span>
                      <span className="text-[13px] text-ink-2">{e.error ? "call failed" : (e.category ?? "no category")}</span>
                    </div>
                  </div>

                  <div className="min-w-0">
                    <ul className="flex flex-col gap-1 text-[13px] text-ink-2">
                      {(e.local_reasons ?? []).map((r, j) => (
                        <li key={j} className="flex gap-2">
                          <span className="mt-2 size-1 shrink-0 rounded-full bg-ink-3" />
                          <span className="font-mono text-[12px] leading-5 break-all">{r}</span>
                        </li>
                      ))}
                    </ul>
                    <p className="mt-3 max-w-[80ch] text-[13px] leading-5 text-ink">
                      {e.error ? <span className="font-mono text-[12px] text-ink-3">{e.error}</span> : e.explanation}
                    </p>
                  </div>

                  <div className="flex flex-col justify-between gap-3">
                    <ScoreRule local={e.local_score} llm={e.error ? null : e.llm_score} threshold={threshold} />
                    <dl className="tabular grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 font-mono text-[12px] text-ink-3">
                      <dt>local</dt>
                      <dd className="text-right text-ink-2">{e.local_score}</dd>
                      <dt>model</dt>
                      <dd className="text-right">{ms(e.latency_ms)}</dd>
                      {e.e2e_ms != null && (
                        <>
                          <dt>capture→verdict</dt>
                          <dd className="text-right">{ms(e.e2e_ms)}</dd>
                        </>
                      )}
                      <dt>tokens</dt>
                      <dd className="text-right">
                        {int(e.prompt_tokens)} + {int(e.output_tokens)}
                      </dd>
                    </dl>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </div>
    </>
  );
}
