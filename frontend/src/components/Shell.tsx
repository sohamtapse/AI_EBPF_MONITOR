"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { Activity, FlaskConical, Gauge, List, Network, ScrollText, ShieldAlert } from "lucide-react";
import { usePoll } from "@/lib/usePoll";
import { duration } from "@/lib/format";
import type { Status } from "@/lib/types";
import { StatusDot, cx } from "./ui";

const StatusCtx = createContext<{ status: Status | null; refresh: () => void; error: string | null }>({
  status: null,
  refresh: () => {},
  error: null,
});

export const useStatus = () => useContext(StatusCtx);

const NAV = [
  { href: "/", label: "Overview", icon: Activity },
  { href: "/events", label: "Events", icon: List },
  { href: "/network", label: "Network", icon: Network },
  { href: "/alerts", label: "Alerts", icon: ShieldAlert },
  { href: "/tests", label: "Tests", icon: FlaskConical },
  { href: "/overhead", label: "Overhead", icon: Gauge },
  { href: "/logs", label: "Logs", icon: ScrollText },
];

function ProbeMark() {
  // a trace entering a hook: the kernel probe the product is built on
  return (
    <svg width="18" height="18" viewBox="0 0 18 18" fill="none" aria-hidden>
      <path d="M1 12h4l2-7 3 10 2-5h5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const { data: status, refresh, error } = usePoll<Status>("/api/status", 5000);

  const [now, setNow] = useState<number | null>(null);
  useEffect(() => {
    const tick = () => setNow(Date.now());
    const id = setInterval(tick, 1000);
    const first = setTimeout(tick, 0);
    return () => {
      clearInterval(id);
      clearTimeout(first);
    };
  }, []);

  const running = status?.monitor.running ?? false;
  const uptime = status?.monitor.since && now ? (now - status.monitor.since) / 1000 : null;
  const llmState = !status ? "idle" : status.llm.reachable && status.llm.loaded !== false ? "live" : status.llm.reachable ? "idle" : "bad";

  return (
    <StatusCtx.Provider value={{ status, refresh, error }}>
      <div className="flex min-h-screen">
        <aside className="sticky top-0 flex h-screen w-[248px] shrink-0 flex-col border-r border-line bg-sunk">
          <div className="flex h-16 items-center gap-2.5 px-5 text-ink">
            <ProbeMark />
            <span className="text-[16px] font-medium">ai-ebpf-monitor</span>
          </div>

          <nav className="flex flex-col gap-0.5 px-3 pt-2" aria-label="Main">
            {NAV.map(({ href, label, icon: Icon }) => {
              const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
              return (
                <Link
                  key={href}
                  href={href}
                  aria-current={active ? "page" : undefined}
                  className={cx(
                    "flex h-9 items-center gap-2.5 rounded-lg px-3 text-[14px] transition-colors duration-150",
                    active
                      ? "bg-raised text-ink shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]"
                      : "text-ink-2 hover:bg-card hover:text-ink",
                  )}
                >
                  <Icon size={16} strokeWidth={1.5} className={active ? "text-accent" : "text-ink-3"} />
                  {label}
                </Link>
              );
            })}
          </nav>

          <div className="mt-auto flex flex-col gap-4 border-t border-line px-5 py-5 text-[13px]">
            <div>
              <div className="flex items-center gap-2">
                <StatusDot state={running ? "live" : "idle"} />
                <span className="text-ink">{running ? "Monitor running" : "Monitor stopped"}</span>
              </div>
              <div className="tabular mt-1 pl-4 font-mono text-[12px] text-ink-3">
                {running ? `pid ${status?.monitor.pid} · ${uptime !== null ? duration(uptime) : ""}` : error ? "dashboard API unreachable" : "no kernel probes attached"}
              </div>
            </div>
            <div>
              <div className="flex items-center gap-2">
                <StatusDot state={llmState} />
                <span className="text-ink">
                  {!status
                    ? "Checking model"
                    : !status.llm.reachable
                      ? "Model unreachable"
                      : status.llm.loaded === false
                        ? "Model not loaded"
                        : "Model ready"}
                </span>
              </div>
              <div className="mt-1 truncate pl-4 font-mono text-[12px] text-ink-3" title={status?.llm.model}>
                {status ? status.llm.url : "…"}
              </div>
            </div>
            {status && (
              <div className="font-mono text-[12px] text-ink-3">
                {status.host.hostname} · {status.host.kernel}
              </div>
            )}
          </div>
        </aside>
        <main className="min-w-0 flex-1">
          <div className="mx-auto max-w-[1560px]">{children}</div>
        </main>
      </div>
    </StatusCtx.Provider>
  );
}
