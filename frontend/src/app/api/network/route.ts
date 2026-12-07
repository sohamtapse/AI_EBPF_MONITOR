import { connection } from "next/server";
import { PATHS } from "@/lib/server/paths";
import { readJson } from "@/lib/server/files";
import { netConnections } from "@/lib/server/db";
import { findMonitor } from "@/lib/server/system";
import { SERVICES, type NetStats, type NetworkResponse } from "@/lib/types";

const WINDOWS = new Set([900, 3600, 21600, 86400]);
const URL_RE = /\b(?:https?|ftps?|wss?):\/\/[^\s'"<>`]+/gi;

export async function GET(req: Request) {
  await connection();
  const sp = new URL(req.url).searchParams;
  const win = Number(sp.get("win") ?? 3600);
  const windowS = WINDOWS.has(win) ? win : 3600;

  const mon = findMonitor();
  const stats = readJson<NetStats>(PATHS.netStats);
  const statsLive = Boolean(mon && stats && stats.pid === mon.pid && Date.now() / 1000 - stats.written < 15);
  const conns = netConnections(windowS, !mon);
  const rows = conns?.rows ?? [];

  // destinations: host (or ip) + port
  const dest = new Map<string, NetworkResponse["destinations"][number]>();
  const domains = new Map<string, NetworkResponse["domains"][number]>();
  const urls = new Map<string, NetworkResponse["urls"][number]>();
  const procs = new Map<string, number>();
  const hostIps = new Map<string, Set<string>>();

  for (const r of rows) {
    const ip = r.dst_ip ?? "";
    const host = r.hostname ?? "";
    const port = r.dst_port ?? 0;
    const comm = r.comm ?? "?";
    procs.set(comm, (procs.get(comm) ?? 0) + 1);

    const key = `${host || ip}:${port}`;
    const d = dest.get(key) ?? {
      host,
      ip,
      port,
      service: SERVICES[port] ?? "",
      connects: 0,
      processes: [],
      first: r.ts_epoch,
      last: r.ts_epoch,
    };
    d.connects++;
    d.first = Math.min(d.first, r.ts_epoch);
    d.last = Math.max(d.last, r.ts_epoch);
    if (!d.processes.includes(comm) && d.processes.length < 6) d.processes.push(comm);
    dest.set(key, d);

    if (host) {
      const dom = domains.get(host) ?? { domain: host, ips: [], lookups: 0, connects: 0, last: 0 };
      dom.connects++;
      dom.last = Math.max(dom.last, r.ts_epoch);
      domains.set(host, dom);
      const set = hostIps.get(host) ?? new Set<string>();
      if (ip) set.add(ip);
      hostIps.set(host, set);
    }

    for (const m of (r.argv ?? "").matchAll(URL_RE)) {
      const url = m[0].replace(/[),.;]+$/, "");
      const u = urls.get(url) ?? { url, count: 0, comm, pid: r.pid, last: r.ts_epoch };
      u.count++;
      u.last = Math.max(u.last, r.ts_epoch);
      urls.set(url, u);
    }
  }

  // DNS answers captured by the sniffer (live snapshot only covers this run)
  for (const q of stats?.dns ?? []) {
    if (conns && q.last < conns.start) continue;
    const dom = domains.get(q.domain) ?? { domain: q.domain, ips: [], lookups: 0, connects: 0, last: 0 };
    dom.lookups = q.count;
    dom.last = Math.max(dom.last, q.last);
    const set = hostIps.get(q.domain) ?? new Set<string>();
    q.ips.forEach((i) => set.add(i));
    hostIps.set(q.domain, set);
    domains.set(q.domain, dom);
  }
  for (const [h, set] of hostIps) {
    const dom = domains.get(h);
    if (dom) dom.ips = [...set].slice(0, 8);
  }

  const body: NetworkResponse = {
    windowS,
    start: conns?.start ?? null,
    end: conns?.end ?? null,
    live: Boolean(mon),
    statsLive,
    stats,
    connects: rows.length,
    destinations: [...dest.values()].sort((a, b) => b.connects - a.connects).slice(0, 100),
    domains: [...domains.values()].sort((a, b) => b.connects + b.lookups - (a.connects + a.lookups)).slice(0, 200),
    urls: [...urls.values()].sort((a, b) => b.last - a.last).slice(0, 100),
    processes: [...procs.entries()].map(([comm, n]) => ({ comm, connects: n })).sort((a, b) => b.connects - a.connects).slice(0, 12),
    recent: rows.slice(0, 100).map((r) => ({
      t: r.ts_epoch,
      pid: r.pid,
      comm: r.comm ?? "?",
      ip: r.dst_ip ?? "",
      port: r.dst_port ?? 0,
      host: r.hostname ?? "",
      argv: r.argv ?? "",
      container: r.container_id ?? "host",
    })),
  };
  return Response.json(body);
}
