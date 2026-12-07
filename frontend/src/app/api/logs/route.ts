import { connection, type NextRequest } from "next/server";
import fs from "node:fs";
import { PATHS } from "@/lib/server/paths";
import { stripAnsi, tailLines } from "@/lib/server/files";
import type { LogKind, LogLine } from "@/lib/types";

const EVENT_RE = /^(\d\d:\d\d:\d\d) \[(EXEC|FORK|EXIT|OPEN|NET_TCP|KEY)\s*\]\s+(.*)$/;

/** Classify monitor.py output; alert and telemetry blocks span several lines. */
function parse(lines: string[]): LogLine[] {
  const out: LogLine[] = [];
  let block: "alert" | "telemetry" | null = null;
  lines.forEach((raw, i) => {
    const text = stripAnsi(raw).replace(/\s+$/, "");
    if (!text) {
      block = null;
      return;
    }
    const ev = EVENT_RE.exec(text);
    if (ev) {
      block = null;
      // monitor.py pads columns with spaces for the terminal; collapse them
      out.push({ n: i, kind: "event", time: ev[1], channel: ev[2], text: ev[3].replace(/ {2,}/g, "  ") });
      return;
    }
    if (/THREAT ALERT|LOCAL ALERT/.test(text)) block = "alert";
    else if (/Network Telemetry/.test(text)) block = "telemetry";
    if (/^[━]+$/.test(text)) {
      if (block === "alert" && out.at(-1)?.kind === "alert") block = null;
      return;
    }
    if (/^[═─\s]+$/.test(text)) return;
    let kind: LogKind = "system";
    if (block) kind = block;
    else if (/(warning|note|error):|^\s+\||^\s*\^|expanded from|^In file included|^\d+ warnings? generated/.test(text))
      kind = "compiler";
    out.push({ n: i, kind, time: null, channel: null, text });
  });
  return out;
}

export async function GET(req: NextRequest) {
  await connection(); // read files and SQLite per request, never at build time
  const s = req.nextUrl.searchParams;
  const limit = Math.min(Math.max(Number(s.get("lines")) || 400, 50), 2000);
  const q = (s.get("q") ?? "").toLowerCase();
  const kinds = new Set((s.get("kinds") ?? "event,alert,system").split(","));
  const channels = new Set((s.get("channels") ?? "").split(",").filter(Boolean));

  let size = 0;
  let modified: number | null = null;
  try {
    const st = fs.statSync(PATHS.monitorLog);
    size = st.size;
    modified = st.mtimeMs;
  } catch {
    return Response.json({ exists: false, lines: [], size: 0, modified: null, path: "logs/monitor.log" });
  }

  let lines = parse(tailLines(PATHS.monitorLog, 2 * 1024 * 1024)).filter((l) => kinds.has(l.kind));
  if (channels.size) lines = lines.filter((l) => l.kind !== "event" || channels.has(l.channel ?? ""));
  if (q) lines = lines.filter((l) => l.text.toLowerCase().includes(q) || l.channel?.toLowerCase() === q);
  return Response.json({
    exists: true,
    lines: lines.slice(-limit),
    matched: lines.length,
    size,
    modified,
    path: "logs/monitor.log",
  });
}
