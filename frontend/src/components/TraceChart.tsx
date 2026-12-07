"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import type { RateBucket } from "@/lib/types";
import { clock, int } from "@/lib/format";
import { CHANNELS } from "@/lib/types";
import { ChannelTag } from "./ui";

export interface AlertMark {
  t: number;
  comm: string;
  pid: number;
  local: number;
  llm: number | null;
  category: string | null;
}

const H = 300;
const M = { top: 16, right: 16, bottom: 52, left: 48 };

/** Fritsch–Carlson monotone cubic: smooth without overshooting below zero. */
export function monotonePath(pts: [number, number][]): string {
  const n = pts.length;
  if (n === 0) return "";
  if (n === 1) return `M${pts[0][0]},${pts[0][1]}`;
  const dx: number[] = [];
  const s: number[] = [];
  for (let i = 0; i < n - 1; i++) {
    dx.push(pts[i + 1][0] - pts[i][0]);
    s.push((pts[i + 1][1] - pts[i][1]) / dx[i]);
  }
  const m: number[] = [s[0]];
  for (let i = 1; i < n - 1; i++) m.push(s[i - 1] * s[i] <= 0 ? 0 : (s[i - 1] + s[i]) / 2);
  m.push(s[n - 2]);
  for (let i = 0; i < n - 1; i++) {
    if (s[i] === 0) {
      m[i] = 0;
      m[i + 1] = 0;
      continue;
    }
    const a = m[i] / s[i];
    const b = m[i + 1] / s[i];
    const h = a * a + b * b;
    if (h > 9) {
      const t = 3 / Math.sqrt(h);
      m[i] = t * a * s[i];
      m[i + 1] = t * b * s[i];
    }
  }
  let d = `M${pts[0][0]},${pts[0][1]}`;
  for (let i = 0; i < n - 1; i++) {
    const h = dx[i] / 3;
    d += `C${pts[i][0] + h},${pts[i][1] + m[i] * h} ${pts[i + 1][0] - h},${pts[i + 1][1] - m[i + 1] * h} ${pts[i + 1][0]},${pts[i + 1][1]}`;
  }
  return d;
}

export function niceMax(v: number): number {
  if (v <= 4) return 4;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const k of [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (k * p >= v) return k * p;
  return 10 * p;
}

export function TraceChart({
  buckets,
  bucketS,
  alerts,
}: {
  buckets: RateBucket[];
  bucketS: number;
  alerts: AlertMark[];
}) {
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
    const t0 = buckets[0]?.t ?? 0;
    const t1 = buckets.at(-1)?.t ?? 1;
    const span = Math.max(t1 - t0, 1);
    const max = niceMax(Math.max(...buckets.map((b) => b.total), 1));
    const x = (t: number) => M.left + ((t - t0) / span) * plotW;
    const y = (v: number) => M.top + plotH - (v / max) * plotH;
    const pts = buckets.map((b) => [x(b.t), y(b.total)] as [number, number]);
    const yTicks = [0, 0.25, 0.5, 0.75, 1].map((f) => f * max);
    const step = Math.max(1, Math.round(buckets.length / Math.max(2, Math.floor(plotW / 110))));
    const xTicks = buckets.filter((_, i) => i % step === 0).map((b) => b.t);
    return { plotW, plotH, t0, t1, span, max, x, y, pts, yTicks, xTicks };
  }, [buckets, w]);

  const alertsByBucket = useMemo(() => {
    const m = new Map<number, AlertMark[]>();
    for (const a of alerts) {
      const b = Math.floor(a.t / bucketS) * bucketS;
      m.set(b, [...(m.get(b) ?? []), a]);
    }
    return m;
  }, [alerts, bucketS]);

  const onMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    const px = e.clientX - r.left;
    if (px < M.left - 8 || px > w - M.right + 8 || !buckets.length) return setHover(null);
    const t = geo.t0 + ((px - M.left) / geo.plotW) * geo.span;
    let best = 0;
    for (let i = 1; i < buckets.length; i++) {
      if (Math.abs(buckets[i].t - t) < Math.abs(buckets[best].t - t)) best = i;
    }
    setHover(best);
  };

  const hb = hover !== null ? buckets[hover] : null;
  const hAlerts = hb ? (alertsByBucket.get(hb.t) ?? []) : [];
  const laneY = M.top + geo.plotH + 30;

  return (
    <div ref={wrap} className="relative">
      <svg
        width={w}
        height={H}
        className="block touch-none select-none"
        onPointerMove={onMove}
        onPointerLeave={() => setHover(null)}
        role="img"
        aria-label={`Events per ${bucketS} seconds; ${alerts.length} LLM triage calls in range`}
      >
        {/* graticule */}
        {geo.yTicks.map((v) => (
          <g key={v}>
            <line x1={M.left} x2={w - M.right} y1={geo.y(v)} y2={geo.y(v)} stroke="var(--color-line)" />
            <text x={M.left - 10} y={geo.y(v) + 4} textAnchor="end" className="fill-ink-3 font-mono text-[11px]">
              {v >= 1000 ? `${v / 1000}k` : v}
            </text>
          </g>
        ))}
        {geo.xTicks.map((t) => (
          <g key={t}>
            <line x1={geo.x(t)} x2={geo.x(t)} y1={M.top} y2={M.top + geo.plotH} stroke="var(--color-line)" strokeDasharray="2 4" />
            <text x={geo.x(t)} y={M.top + geo.plotH + 18} textAnchor="middle" className="fill-ink-3 font-mono text-[11px]">
              {clock(t, bucketS < 60)}
            </text>
          </g>
        ))}

        {/* alert lane */}
        <text x={M.left - 10} y={laneY + 4} textAnchor="end" className="fill-ink-3 text-[11px]">
          LLM
        </text>
        <line x1={M.left} x2={w - M.right} y1={laneY} y2={laneY} stroke="var(--color-line)" />
        {[...alertsByBucket.entries()].map(([t, list]) => {
          const high = list.some((a) => (a.llm ?? 0) >= 70);
          return (
            <circle
              key={t}
              cx={geo.x(t)}
              cy={laneY}
              r={4}
              fill={high ? "var(--color-neg)" : "var(--color-ink-2)"}
              stroke="var(--color-card)"
              strokeWidth={2}
            />
          );
        })}

        {/* the trace */}
        <path d={monotonePath(geo.pts)} fill="none" stroke="var(--color-accent)" strokeWidth={2} strokeLinejoin="round" />

        {hb && (
          <g pointerEvents="none">
            <line x1={geo.x(hb.t)} x2={geo.x(hb.t)} y1={M.top} y2={laneY} stroke="var(--color-line-strong)" />
            <circle cx={geo.x(hb.t)} cy={geo.y(hb.total)} r={4} fill="var(--color-accent)" stroke="var(--color-card)" strokeWidth={2} />
          </g>
        )}
      </svg>

      {hb && (
        <div
          className="pointer-events-none absolute top-3 z-10 w-60 rounded-lg border border-line-strong bg-raised p-3 text-[12px] shadow-[0_8px_24px_rgba(0,0,0,0.35)]"
          style={{
            left: Math.min(Math.max(geo.x(hb.t) + 12, 0), w - 252),
          }}
        >
          <div className="flex items-baseline justify-between">
            <span className="font-mono text-ink-2">{clock(hb.t)}</span>
            <span className="tabular font-medium text-ink">{int(hb.total)} events</span>
          </div>
          <div className="mt-2 flex flex-col gap-1">
            {CHANNELS.filter((c) => hb.by[c]).map((c) => (
              <div key={c} className="flex items-center justify-between">
                <ChannelTag ch={c} />
                <span className="tabular font-mono text-ink-2">{int(hb.by[c])}</span>
              </div>
            ))}
          </div>
          {hAlerts.length > 0 && (
            <div className="mt-2 border-t border-line pt-2">
              {hAlerts.slice(0, 3).map((a, i) => (
                <div key={i} className="flex justify-between gap-2 text-ink-2">
                  <span className="truncate">
                    {a.comm} <span className="text-ink-3">{a.pid}</span>
                  </span>
                  <span className={(a.llm ?? 0) >= 70 ? "text-neg" : ""}>{a.llm ?? "err"}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      <table className="sr-only">
        <caption>Events per bucket</caption>
        <thead>
          <tr>
            <th>Time</th>
            <th>Events</th>
          </tr>
        </thead>
        <tbody>
          {buckets.map((b) => (
            <tr key={b.t}>
              <td>{clock(b.t)}</td>
              <td>{b.total}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
