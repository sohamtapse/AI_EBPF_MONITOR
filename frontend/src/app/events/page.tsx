"use client";

import { useEffect, useState } from "react";
import { Pause, Play } from "lucide-react";
import { Button, ChannelTag, Empty, Input, PageHeader, Panel, cx } from "@/components/ui";
import { usePoll } from "@/lib/usePoll";
import { CHANNELS, type Channel, type EventRow } from "@/lib/types";

function openMode(flags: number | null) {
  if (flags === null) return "";
  const acc = { 0: "r", 1: "w", 2: "rw" }[flags & 3] ?? "?";
  return acc + (flags & 0x40 ? "+creat" : "") + (flags & 0x200 ? "+trunc" : "");
}

function Detail({ e }: { e: EventRow }) {
  if (e.event_type === "OPEN")
    return (
      <>
        <span className="text-ink">{e.filename}</span>
        <span className="ml-2 text-ink-3">{openMode(e.open_flags)}</span>
      </>
    );
  if (e.event_type === "EXEC") return <span className="text-ink">{e.argv ?? e.filename}</span>;
  if (e.event_type === "NET_TCP")
    return (
      <>
        <span className="text-ink">
          {e.dst_ip}:{e.dst_port}
        </span>
        {e.hostname && <span className="ml-2 text-ink-2">{e.hostname}</span>}
        {e.argv && <span className="ml-2 text-ink-3">{e.argv}</span>}
      </>
    );
  return <span className="text-ink-3">–</span>;
}

export default function EventsPage() {
  const [types, setTypes] = useState<Channel[]>([]);
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [pid, setPid] = useState("");
  const [follow, setFollow] = useState(true);
  const [olderPages, setOlderPages] = useState<{ url: string; rows: EventRow[] }>({ url: "", rows: [] });
  const [loadingMore, setLoadingMore] = useState(false);

  // debounce text filters
  useEffect(() => {
    const t = setTimeout(() => setQuery(q.trim()), 300);
    return () => clearTimeout(t);
  }, [q]);

  const params = new URLSearchParams();
  if (types.length) params.set("types", types.join(","));
  if (query) params.set("q", query);
  if (Number(pid)) params.set("pid", pid);
  params.set("limit", "200");
  const url = `/api/events?${params}`;
  const { data, error, loading } = usePoll<{ rows: EventRow[] }>(url, follow ? 2000 : 0);

  const older = olderPages.url === url ? olderPages.rows : [];
  const rows = [...(data?.rows ?? []), ...older];
  const toggle = (c: Channel) => setTypes((t) => (t.includes(c) ? t.filter((x) => x !== c) : [...t, c]));

  const more = async () => {
    const last = rows.at(-1);
    if (!last) return;
    setLoadingMore(true);
    setFollow(false);
    const p = new URLSearchParams(params);
    p.set("before", String(last.id));
    try {
      const r = await fetch(`/api/events?${p}`);
      const j = (await r.json()) as { rows: EventRow[] };
      setOlderPages({ url, rows: [...older, ...j.rows] });
    } finally {
      setLoadingMore(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Events"
        meta="Every exec, file open, TCP connect, fork and exit the probes saw, newest first"
        actions={
          <Button variant="secondary" onClick={() => setFollow((f) => !f)}>
            {follow ? <Pause size={14} strokeWidth={1.5} /> : <Play size={14} strokeWidth={1.5} />}
            {follow ? "Pause" : "Follow"}
          </Button>
        }
      />
      <div className="enter flex flex-col gap-4 px-8 py-6">
        <div className="flex flex-wrap items-center gap-2">
          {CHANNELS.map((c) => {
            const on = types.length === 0 || types.includes(c);
            return (
              <button
                key={c}
                onClick={() => toggle(c)}
                aria-pressed={types.includes(c)}
                className={cx("rounded transition-opacity duration-150", on ? "opacity-100" : "opacity-40 hover:opacity-70")}
              >
                <ChannelTag ch={c} />
              </button>
            );
          })}
          <span className="mx-2 h-5 w-px bg-line" />
          <Input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search"
            aria-label="Search process, file, argv, address or host"
            className="w-72"
          />
          <Input
            value={pid}
            onChange={(e) => setPid(e.target.value.replace(/\D/g, ""))}
            placeholder="PID"
            aria-label="Process or parent PID"
            className="w-28 font-mono"
          />
          {(types.length > 0 || q || pid) && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                setTypes([]);
                setQ("");
                setPid("");
              }}
            >
              Clear
            </Button>
          )}
          <span className="ml-auto text-[12px] text-ink-3">
            {error ? error : follow ? "Refreshing every 2 s" : "Paused"}
          </span>
        </div>

        <Panel flush>
          {!loading && rows.length === 0 ? (
            <Empty title={query || pid || types.length ? "No events match" : "No events recorded yet"}>
              {query || pid || types.length ? "Try a shorter search or another channel." : "Start the monitor from Overview."}
            </Empty>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-[13px]">
                <thead className="sticky top-0 bg-card">
                  <tr className="border-b border-line text-left text-[12px] text-ink-3">
                    <th className="w-24 px-5 py-2 font-normal">Time</th>
                    <th className="w-16 py-2 font-normal">Channel</th>
                    <th className="w-20 py-2 pl-4 text-right font-normal">PID</th>
                    <th className="w-20 py-2 text-right font-normal">PPID</th>
                    <th className="w-40 py-2 pl-6 font-normal">Process</th>
                    <th className="py-2 pr-5 font-normal">Detail</th>
                  </tr>
                </thead>
                <tbody className="font-mono text-[12px]">
                  {rows.map((e) => (
                    <tr key={e.id} className="border-b border-line last:border-0 hover:bg-raised/40">
                      <td className="tabular px-5 py-1.5 text-ink-3">
                        {new Date(e.ts).toLocaleTimeString("en-GB")}
                      </td>
                      <td className="py-1.5">
                        <ChannelTag ch={e.event_type} />
                      </td>
                      <td className="tabular py-1.5 pl-4 text-right">
                        <button className="text-ink-2 hover:text-ink" onClick={() => setPid(String(e.pid))}>
                          {e.pid}
                        </button>
                      </td>
                      <td className="tabular py-1.5 text-right text-ink-3">{e.ppid || ""}</td>
                      <td className="max-w-40 truncate py-1.5 pl-6 font-sans text-[13px]">
                        {e.comm}
                        {e.container_id !== "host" && <span className="ml-2 text-ink-3">{e.container_id}</span>}
                      </td>
                      <td className="max-w-0 truncate py-1.5 pr-5" title={e.argv ?? e.filename ?? undefined}>
                        <Detail e={e} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {rows.length >= 200 && (
            <div className="flex justify-center border-t border-line p-3">
              <Button size="sm" variant="ghost" onClick={more} disabled={loadingMore}>
                {loadingMore ? "Loading" : "Load older events"}
              </Button>
            </div>
          )}
        </Panel>
      </div>
    </>
  );
}
