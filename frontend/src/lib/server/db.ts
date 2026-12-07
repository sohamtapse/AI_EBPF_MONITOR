import { DatabaseSync } from "node:sqlite";
import { PATHS } from "./paths";
import { exists } from "./files";
import type { EventRow, RateBucket } from "@/lib/types";

const CHANNELS = ["EXEC", "OPEN", "NET_TCP", "FORK", "EXIT"] as const;

function open(): DatabaseSync | null {
  if (!exists(PATHS.db)) return null;
  // readOnly still needs write access to events.db-shm (WAL mode); the
  // monitor hands its files to the sudo user so this works unprivileged.
  const db = new DatabaseSync(PATHS.db, { readOnly: true });
  db.exec("PRAGMA busy_timeout = 2000");
  return db;
}

function withDb<T>(fn: (db: DatabaseSync) => T, empty: T): T {
  const db = open();
  if (!db) return empty;
  try {
    return fn(db);
  } finally {
    db.close();
  }
}

export interface EventQuery {
  types?: string[];
  pid?: number;
  q?: string;
  before?: number;
  limit?: number;
}

export function queryEvents(o: EventQuery): EventRow[] {
  return withDb((db) => {
    const where: string[] = [];
    const args: (string | number)[] = [];
    const types = (o.types ?? []).filter((t) => (CHANNELS as readonly string[]).includes(t));
    if (types.length) {
      where.push(`event_type IN (${types.map(() => "?").join(",")})`);
      args.push(...types);
    }
    if (o.pid) {
      where.push("(pid = ? OR ppid = ?)");
      args.push(o.pid, o.pid);
    }
    if (o.q) {
      where.push(
        "(comm LIKE ? OR filename LIKE ? OR argv LIKE ? OR dst_ip LIKE ? OR hostname LIKE ?)",
      );
      const like = `%${o.q}%`;
      args.push(like, like, like, like, like);
    }
    if (o.before) {
      where.push("id < ?");
      args.push(o.before);
    }
    const sql =
      "SELECT id, ts, ts_epoch, event_type, pid, ppid, comm, container_id, filename, argv, " +
      "open_flags, dst_ip, dst_port, hostname FROM events" +
      (where.length ? ` WHERE ${where.join(" AND ")}` : "") +
      " ORDER BY id DESC LIMIT ?";
    args.push(Math.min(Math.max(o.limit ?? 200, 1), 1000));
    return db.prepare(sql).all(...args) as unknown as EventRow[];
  }, []);
}

export interface RateResult {
  end: number;
  start: number;
  bucketS: number;
  buckets: RateBucket[];
  totals: Record<string, number>;
  total: number;
  previousTotal: number;
  dbRows: number;
}

/** Events per bucket per channel over a window ending now (or at the last event). */
export function eventRate(windowS: number, bucketS: number, endAtLatest: boolean): RateResult | null {
  return withDb<RateResult | null>((db) => {
    const latest = db.prepare("SELECT MAX(ts_epoch) AS m, MAX(id) AS n FROM events").get() as {
      m: number | null;
      n: number | null;
    };
    if (!latest?.m) return null;
    const now = Date.now() / 1000;
    const end = endAtLatest ? latest.m : now;
    const start = end - windowS;
    const rows = db
      .prepare(
        "SELECT CAST(ts_epoch / ? AS INTEGER) * ? AS b, event_type AS t, COUNT(*) AS c " +
          "FROM events WHERE ts_epoch > ? AND ts_epoch <= ? GROUP BY b, t",
      )
      .all(bucketS, bucketS, start, end) as { b: number; t: string; c: number }[];
    const prev = db
      .prepare("SELECT COUNT(*) AS c FROM events WHERE ts_epoch > ? AND ts_epoch <= ?")
      .get(start - windowS, start) as { c: number };

    const first = Math.floor(start / bucketS) * bucketS;
    const map = new Map<number, RateBucket>();
    for (let b = first; b <= end; b += bucketS) map.set(b, { t: b, total: 0, by: {} });
    const totals: Record<string, number> = {};
    let total = 0;
    for (const r of rows) {
      const bucket = map.get(r.b);
      if (bucket) {
        bucket.total += r.c;
        bucket.by[r.t] = (bucket.by[r.t] ?? 0) + r.c;
      }
      totals[r.t] = (totals[r.t] ?? 0) + r.c;
      total += r.c;
    }
    return {
      end,
      start,
      bucketS,
      buckets: [...map.values()],
      totals,
      total,
      previousTotal: prev.c,
      dbRows: latest.n ?? 0,
    };
  }, null);
}

export interface NetRow {
  ts_epoch: number;
  pid: number;
  comm: string | null;
  container_id: string | null;
  argv: string | null;
  dst_ip: string | null;
  dst_port: number | null;
  hostname: string | null;
}

/** NET_TCP connects in a window ending now (or at the last connect), newest first. */
export function netConnections(
  windowS: number,
  endAtLatest: boolean,
  limit = 5000,
): { rows: NetRow[]; start: number; end: number } | null {
  return withDb<{ rows: NetRow[]; start: number; end: number } | null>((db) => {
    const latest = db
      .prepare("SELECT MAX(ts_epoch) AS m FROM events WHERE event_type = 'NET_TCP'")
      .get() as { m: number | null };
    if (!latest?.m) return null;
    const end = endAtLatest ? latest.m : Date.now() / 1000;
    const start = end - windowS;
    const rows = db
      .prepare(
        "SELECT ts_epoch, pid, comm, container_id, argv, dst_ip, dst_port, hostname FROM events " +
          "WHERE event_type = 'NET_TCP' AND ts_epoch > ? AND ts_epoch <= ? ORDER BY ts_epoch DESC LIMIT ?",
      )
      .all(start, end, limit) as unknown as NetRow[];
    return { rows, start, end };
  }, null);
}
