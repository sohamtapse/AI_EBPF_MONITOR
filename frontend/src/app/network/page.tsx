"use client";

import { useState } from "react";
import { BarRow, Empty, PageHeader, Panel, Segmented, Stat, cx } from "@/components/ui";
import { ThroughputChart } from "@/components/ThroughputChart";
import { usePoll } from "@/lib/usePoll";
import { bytes, clock, int } from "@/lib/format";
import { SERVICES, type NetworkResponse } from "@/lib/types";

type Win = "900" | "3600" | "21600" | "86400";
const WIN_LABEL: Record<Win, string> = { "900": "15m", "3600": "1h", "21600": "6h", "86400": "24h" };

const th = "py-2 font-normal";
const row = "border-b border-line last:border-0 hover:bg-raised/40";

function Service({ port }: { port: number }) {
  const name = SERVICES[port];
  return (
    <span className="font-mono">
      {port}
      {name && <span className="ml-1.5 font-sans text-ink-3">{name}</span>}
    </span>
  );
}

function Endpoint({ ip, host, port }: { ip: string; host?: string; port?: number }) {
  return (
    <span className="min-w-0">
      {host ? (
        <>
          <span className="font-sans text-[13px] text-ink">{host}</span>
          <span className="ml-2 text-ink-3">{ip}</span>
        </>
      ) : (
        <span className="text-ink">{ip}</span>
      )}
      {port !== undefined && <span className="text-ink-3">:{port}</span>}
    </span>
  );
}

export default function NetworkPage() {
  const [win, setWin] = useState<Win>("3600");
  const { data, loading } = usePoll<NetworkResponse>(`/api/network?win=${win}`, 5000);

  const s = data?.stats ?? null;
  const live = data?.statsLive ?? false;
  const w = s?.window_s ?? 5;
  const history = s?.history ?? [];
  const ports = s?.top_dst_ports ?? [];
  const maxPort = Math.max(...ports.map((p) => p.packets), 0);
  const procs = data?.processes ?? [];
  const maxProc = Math.max(...procs.map((p) => p.connects), 0);
  const winLabel = WIN_LABEL[win];

  return (
    <>
      <PageHeader
        title="Network"
        meta={
          !data
            ? "Loading"
            : live
              ? `Live · packets every ${w} s · connections over the last ${winLabel}`
              : data.end
                ? `Monitor stopped · connections in the last ${winLabel} of recording, up to ${clock(data.end)}`
                : "No network activity recorded yet"
        }
        actions={
          <Segmented
            label="Time window"
            value={win}
            onChange={setWin}
            options={(Object.keys(WIN_LABEL) as Win[]).map((v) => ({ value: v, label: WIN_LABEL[v] }))}
          />
        }
      />

      <div className="enter flex flex-col gap-6 px-8 py-6">
        <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
          <Stat
            label="Receiving"
            value={live && s ? `${bytes(s.window.bytes_in / w)}/s` : "–"}
            sub={s ? `${bytes(s.total.bytes_in)} since the monitor started` : "needs the monitor running"}
          />
          <Stat
            label="Sending"
            value={live && s ? `${bytes(s.window.bytes_out / w)}/s` : "–"}
            sub={s ? `${bytes(s.total.bytes_out)} since the monitor started` : "needs the monitor running"}
          />
          <Stat
            label="Packets per second"
            value={live && s ? int((s.window.pkts_in + s.window.pkts_out) / w) : "–"}
            sub={s ? `${int(s.active_flows)} active flows · ${int(s.tcp_flows)} TCP, ${int(s.udp_flows)} UDP` : "–"}
          />
          <Stat
            label={`TCP connects, last ${winLabel}`}
            value={data ? int(data.connects) : "–"}
            sub={data ? `${int(data.destinations.length)} destinations · ${int(data.domains.length)} domains` : "–"}
          />
        </div>

        <Panel title="Throughput" meta={`bytes per second, one point per ${w} s window, last hour of this run`}>
          {history.length > 1 ? (
            <ThroughputChart points={history} windowS={w} />
          ) : (
            <Empty title="No packet data yet">
              Packet counts come from the running monitor and start after its first {w} second window.
            </Empty>
          )}
        </Panel>

        <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
          <Panel title="Domains" meta="from DNS answers and TCP connects" flush>
            {data && data.domains.length > 0 ? (
              <div className="max-h-[420px] overflow-auto">
                <table className="w-full text-[13px]">
                  <thead className="sticky top-0 bg-card">
                    <tr className="border-b border-line text-left text-[12px] text-ink-3">
                      <th className={cx(th, "px-5")}>Domain</th>
                      <th className={th}>Addresses</th>
                      <th className={cx(th, "text-right")}>Lookups</th>
                      <th className={cx(th, "text-right")}>Connects</th>
                      <th className={cx(th, "pr-5 text-right")}>Last seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.domains.map((d) => (
                      <tr key={d.domain} className={row}>
                        <td className="max-w-72 truncate px-5 py-1.5" title={d.domain}>
                          {d.domain}
                        </td>
                        <td className="max-w-56 truncate py-1.5 font-mono text-[12px] text-ink-3" title={d.ips.join(", ")}>
                          {d.ips.slice(0, 2).join(", ")}
                          {d.ips.length > 2 && ` +${d.ips.length - 2}`}
                        </td>
                        <td className="tabular py-1.5 text-right font-mono text-[12px] text-ink-2">{d.lookups || ""}</td>
                        <td className="tabular py-1.5 text-right font-mono text-[12px]">{d.connects || ""}</td>
                        <td className="tabular py-1.5 pr-5 text-right font-mono text-[12px] text-ink-3">{clock(d.last)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty title={loading ? "Loading" : "No domains seen"}>
                Domains appear when a process resolves a name or connects to a host the monitor could name.
              </Empty>
            )}
          </Panel>

          <div className="flex flex-col gap-6">
            <Panel title="Remote ports" meta={live ? `packets, last ${w} s` : "last window"}>
              {ports.length ? (
                ports.slice(0, 8).map((p) => (
                  <BarRow
                    key={p.port}
                    label={<Service port={p.port} />}
                    value={p.packets}
                    max={maxPort}
                    display={int(p.packets)}
                    color="var(--color-ch-net)"
                  />
                ))
              ) : (
                <p className="text-[13px] text-ink-3">No packets in the last window.</p>
              )}
            </Panel>
            <Panel title="Processes connecting" meta={`TCP connects, last ${winLabel}`}>
              {procs.length ? (
                procs.slice(0, 8).map((p) => (
                  <BarRow key={p.comm} label={p.comm} value={p.connects} max={maxProc} display={int(p.connects)} />
                ))
              ) : (
                <p className="text-[13px] text-ink-3">No connections in this window.</p>
              )}
            </Panel>
          </div>
        </div>

        <Panel title="Destinations" meta={`where processes connected, last ${winLabel}`} flush>
          {data && data.destinations.length > 0 ? (
            <div className="max-h-[420px] overflow-auto">
              <table className="w-full text-[13px]">
                <thead className="sticky top-0 bg-card">
                  <tr className="border-b border-line text-left text-[12px] text-ink-3">
                    <th className={cx(th, "px-5")}>Destination</th>
                    <th className={th}>Port</th>
                    <th className={cx(th, "text-right")}>Connects</th>
                    <th className={cx(th, "pl-6")}>Processes</th>
                    <th className={cx(th, "pr-5 text-right")}>Last</th>
                  </tr>
                </thead>
                <tbody className="font-mono text-[12px]">
                  {data.destinations.map((d) => (
                    <tr key={`${d.host || d.ip}:${d.port}`} className={row}>
                      <td className="max-w-96 truncate px-5 py-1.5">
                        <Endpoint ip={d.ip} host={d.host} />
                      </td>
                      <td className="py-1.5">
                        <Service port={d.port} />
                      </td>
                      <td className="tabular py-1.5 text-right">{int(d.connects)}</td>
                      <td className="max-w-64 truncate py-1.5 pl-6 font-sans text-[13px] text-ink-2">
                        {d.processes.join(", ")}
                      </td>
                      <td className="tabular py-1.5 pr-5 text-right text-ink-3">{clock(d.last)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty title={loading ? "Loading" : "No connections in this window"}>Try a longer window.</Empty>
          )}
        </Panel>

        <Panel title="Links" meta="URLs found in the command lines of connecting processes" flush>
          {data && data.urls.length > 0 ? (
            <table className="w-full text-[13px]">
              <thead>
                <tr className="border-b border-line text-left text-[12px] text-ink-3">
                  <th className={cx(th, "px-5")}>URL</th>
                  <th className={th}>Process</th>
                  <th className={cx(th, "text-right")}>Seen</th>
                  <th className={cx(th, "pr-5 text-right")}>Last</th>
                </tr>
              </thead>
              <tbody className="font-mono text-[12px]">
                {data.urls.map((u) => (
                  <tr key={u.url} className={row}>
                    <td className="max-w-0 truncate px-5 py-1.5 text-ink" title={u.url}>
                      {u.url}
                    </td>
                    <td className="w-48 truncate py-1.5 font-sans text-[13px] text-ink-2">
                      {u.comm} <span className="font-mono text-[12px] text-ink-3">{u.pid}</span>
                    </td>
                    <td className="tabular w-16 py-1.5 text-right">{int(u.count)}</td>
                    <td className="tabular w-24 py-1.5 pr-5 text-right text-ink-3">{clock(u.last)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <Empty title="No links seen">
              Links show up when a process like curl or wget connects with a URL in its arguments.
            </Empty>
          )}
        </Panel>

        <Panel
          title="Active flows"
          meta={live ? "packet flows seen in the last 60 s, largest first" : "from the last snapshot"}
          flush
        >
          {s && s.flows.length > 0 ? (
            <div className="max-h-[420px] overflow-auto">
              <table className="w-full text-[13px]">
                <thead className="sticky top-0 bg-card">
                  <tr className="border-b border-line text-left text-[12px] text-ink-3">
                    <th className={cx(th, "w-16 px-5")}>Proto</th>
                    <th className={cx(th, "w-12")}>Dir</th>
                    <th className={th}>Source</th>
                    <th className={th}>Destination</th>
                    <th className={cx(th, "text-right")}>Packets</th>
                    <th className={cx(th, "text-right")}>Bytes</th>
                    <th className={cx(th, "pr-5 text-right")}>Idle</th>
                  </tr>
                </thead>
                <tbody className="font-mono text-[12px]">
                  {s.flows.map((f, i) => (
                    <tr key={`${f.src}:${f.sport}-${f.dst}:${f.dport}-${f.proto}-${i}`} className={row}>
                      <td className="px-5 py-1.5 text-ink-2">{f.proto}</td>
                      <td className="py-1.5 text-ink-3">{f.dir}</td>
                      <td className="max-w-64 truncate py-1.5">
                        <Endpoint ip={f.src} host={f.src_host} port={f.sport} />
                      </td>
                      <td className="max-w-72 truncate py-1.5">
                        <Endpoint ip={f.dst} host={f.dst_host} port={f.dport} />
                      </td>
                      <td className="tabular py-1.5 text-right">{int(f.packets)}</td>
                      <td className="tabular py-1.5 text-right">{bytes(f.bytes)}</td>
                      <td className="tabular py-1.5 pr-5 text-right text-ink-3">{f.idle_s.toFixed(0)} s</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty title="No flows">Flows are tracked while the monitor runs.</Empty>
          )}
        </Panel>

        <Panel title="Recent connections" meta="latest TCP connects, newest first" flush>
          {data && data.recent.length > 0 ? (
            <div className="max-h-[480px] overflow-auto">
              <table className="w-full text-[13px]">
                <thead className="sticky top-0 bg-card">
                  <tr className="border-b border-line text-left text-[12px] text-ink-3">
                    <th className={cx(th, "w-24 px-5")}>Time</th>
                    <th className={cx(th, "w-48")}>Process</th>
                    <th className={th}>Destination</th>
                    <th className={cx(th, "pr-5")}>Command</th>
                  </tr>
                </thead>
                <tbody className="font-mono text-[12px]">
                  {data.recent.map((c, i) => (
                    <tr key={`${c.t}-${c.pid}-${i}`} className={row}>
                      <td className="tabular px-5 py-1.5 text-ink-3">{clock(c.t)}</td>
                      <td className="max-w-48 truncate py-1.5 font-sans text-[13px]">
                        {c.comm} <span className="font-mono text-[12px] text-ink-3">{c.pid}</span>
                        {c.container !== "host" && <span className="ml-2 text-ink-3">{c.container}</span>}
                      </td>
                      <td className="max-w-80 truncate py-1.5">
                        <Endpoint ip={c.ip} host={c.host} port={c.port} />
                      </td>
                      <td className="max-w-0 truncate py-1.5 pr-5 text-ink-2" title={c.argv}>
                        {c.argv}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty title={loading ? "Loading" : "No connections recorded"} />
          )}
        </Panel>
      </div>
    </>
  );
}
