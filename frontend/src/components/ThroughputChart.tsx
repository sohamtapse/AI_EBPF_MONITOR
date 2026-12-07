"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { bytes, clock, int } from "@/lib/format";
import { monotonePath, niceMax } from "./TraceChart";

export interface ThroughputPoint {
  t: number;
  bytes_in: number;
  bytes_out: number;
  pkts_in: number;
  pkts_out: number;
}

const H = 240;
const M = { top: 16, right: 16, bottom: 28, left: 84 };
const SERIES = [
  { key: "bytes_in", label: "Received", color: "var(--color-ch-net)" },
  { key: "bytes_out", label: "Sent", color: "var(--color-ch-exec)" },
] as const;

/** Bytes per second in and out, one point per telemetry window. */
export function ThroughputChart({ points, windowS }: { points: ThroughputPoint[]; windowS: number }) {
  const wrap = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(800);
  const [hover, setHover] = useState<number | null>(null);

  useEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setW(Math.max(320, e.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const geo = useMemo(() => {
    const plotW = w - M.left - M.right;
    const plotH = H - M.top - M.bottom;
    const t0 = points[0]?.t ?? 0;
    const span = Math.max((points.at(-1)?.t ?? 1) - t0, 1);
    const rate = (p: ThroughputPoint, k: "bytes_in" | "bytes_out") => p[k] / windowS;
    const max = niceMax(Math.max(...points.flatMap((p) => [rate(p, "bytes_in"), rate(p, "bytes_out")]), 1));
    const x = (t: number) => M.left + ((t - t0) / span) * plotW;
    const y = (v: number) => M.top + plotH - (v / max) * plotH;
    const lines = SERIES.map((s) => monotonePath(points.map((p) => [x(p.t), y(rate(p, s.key))] as [number, number])));
    const step = Math.max(1, Math.round(points.length / Math.max(2, Math.floor(plotW / 110))));
    return {
      plotW,
      plotH,
      t0,
      span,
      x,
      y,
      rate,
      lines,
      yTicks: [0, 0.5, 1].map((f) => f * max),
      xTicks: points.filter((_, i) => i % step === 0).map((p) => p.t),
    };
  }, [points, w, windowS]);

  const onMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const px = e.clientX - e.currentTarget.getBoundingClientRect().left;
    if (px < M.left - 8 || px > w - M.right + 8 || !points.length) return setHover(null);
    const t = geo.t0 + ((px - M.left) / geo.plotW) * geo.span;
    let best = 0;
    for (let i = 1; i < points.length; i++) if (Math.abs(points[i].t - t) < Math.abs(points[best].t - t)) best = i;
    setHover(best);
  };

  const hp = hover !== null ? points[hover] : null;

  return (
    <div ref={wrap} className="relative">
      <div className="mb-3 flex gap-5 text-[12px] text-ink-2">
        {SERIES.map((s) => (
          <span key={s.key} className="inline-flex items-center gap-2">
            <span className="h-0.5 w-4 rounded-full" style={{ background: s.color }} />
            {s.label}
          </span>
        ))}
      </div>
      <svg
        width={w}
        height={H}
        className="block touch-none select-none"
        onPointerMove={onMove}
        onPointerLeave={() => setHover(null)}
        role="img"
        aria-label="Bytes per second received and sent"
      >
        {geo.yTicks.map((v) => (
          <g key={v}>
            <line x1={M.left} x2={w - M.right} y1={geo.y(v)} y2={geo.y(v)} stroke="var(--color-line)" />
            <text x={M.left - 10} y={geo.y(v) + 4} textAnchor="end" className="fill-ink-3 font-mono text-[11px]">
              {v === 0 ? "0" : `${bytes(v)}/s`}
            </text>
          </g>
        ))}
        {geo.xTicks.map((t) => (
          <text key={t} x={geo.x(t)} y={H - 8} textAnchor={geo.x(t) > w - M.right - 40 ? "end" : "middle"} className="fill-ink-3 font-mono text-[11px]">
            {clock(t, geo.span < 600)}
          </text>
        ))}
        {SERIES.map((s, i) => (
          <path key={s.key} d={geo.lines[i]} fill="none" stroke={s.color} strokeWidth={2} strokeLinejoin="round" />
        ))}
        {hp && (
          <g pointerEvents="none">
            <line x1={geo.x(hp.t)} x2={geo.x(hp.t)} y1={M.top} y2={M.top + geo.plotH} stroke="var(--color-line-strong)" />
            {SERIES.map((s) => (
              <circle
                key={s.key}
                cx={geo.x(hp.t)}
                cy={geo.y(geo.rate(hp, s.key))}
                r={4}
                fill={s.color}
                stroke="var(--color-card)"
                strokeWidth={2}
              />
            ))}
          </g>
        )}
      </svg>
      {hp && (
        <div
          className="pointer-events-none absolute top-10 z-10 w-56 rounded-lg border border-line-strong bg-raised p-3 text-[12px] shadow-[0_8px_24px_rgba(0,0,0,0.35)]"
          style={{ left: Math.min(Math.max(geo.x(hp.t) + 12, 0), w - 236) }}
        >
          <div className="font-mono text-ink-2">{clock(hp.t)}</div>
          <div className="mt-2 grid grid-cols-[1fr_auto_auto] gap-x-3 gap-y-1">
            {SERIES.map((s) => (
              <div key={s.key} className="contents">
                <span className="inline-flex items-center gap-2 text-ink-2">
                  <span className="h-2 w-2 rounded-full" style={{ background: s.color }} />
                  {s.label}
                </span>
                <span className="tabular text-right font-mono text-ink">{bytes(geo.rate(hp, s.key))}/s</span>
                <span className="tabular text-right font-mono text-ink-3">
                  {int((s.key === "bytes_in" ? hp.pkts_in : hp.pkts_out) / windowS)} pkt/s
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
      <table className="sr-only">
        <caption>Bytes per second received and sent</caption>
        <thead>
          <tr>
            <th>Time</th>
            <th>Received B/s</th>
            <th>Sent B/s</th>
          </tr>
        </thead>
        <tbody>
          {points.map((p) => (
            <tr key={p.t}>
              <td>{clock(p.t)}</td>
              <td>{Math.round(p.bytes_in / windowS)}</td>
              <td>{Math.round(p.bytes_out / windowS)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
