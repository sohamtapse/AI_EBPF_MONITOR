"use client";

import { useState } from "react";
import { Play, Square } from "lucide-react";
import { post } from "@/lib/usePoll";
import { useStatus } from "./Shell";
import { Button, Code } from "./ui";

/** Start/stop monitor.py. Needs passwordless sudo; otherwise shows the command to run. */
export function MonitorControl() {
  const { status, refresh } = useStatus();
  const [busy, setBusy] = useState(false);
  const [manual, setManual] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const running = status?.monitor.running ?? false;

  const act = async () => {
    setBusy(true);
    setError(null);
    setManual(null);
    try {
      await post("/api/monitor", { action: running ? "stop" : "start" });
      setTimeout(refresh, 1500);
    } catch (e) {
      const err = e as Error & { manual?: string };
      setError(err.message);
      if (err.manual) setManual(err.manual);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="relative">
      <Button variant={running ? "secondary" : "primary"} onClick={act} disabled={busy || !status}>
        {running ? <Square size={14} strokeWidth={1.5} /> : <Play size={14} strokeWidth={1.5} />}
        {running ? "Stop monitor" : "Start monitor"}
      </Button>
      {error && (
        <div className="absolute top-11 right-0 z-20 w-[440px] rounded-xl border border-line-strong bg-raised p-4 text-[13px] shadow-[0_8px_24px_rgba(0,0,0,0.35)]">
          <div className="text-ink">{error}</div>
          {manual && (
            <>
              <p className="mt-2 text-ink-2">Run this once in a terminal, then try again:</p>
              <div className="mt-2 overflow-x-auto">
                <Code>{manual}</Code>
              </div>
              <p className="mt-3 text-[12px] text-ink-3">
                It allows only the monitor&apos;s start and stop helpers to run without a password.
                Undo with --remove.
              </p>
            </>
          )}
          <div className="mt-3 flex justify-end">
            <Button size="sm" variant="ghost" onClick={() => setError(null)}>
              Close
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
