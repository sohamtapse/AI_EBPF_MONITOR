"use client";

import { useState } from "react";
import { RotateCcw } from "lucide-react";
import { post } from "@/lib/usePoll";
import { useStatus } from "./Shell";
import { Button } from "./ui";

/** Clears recorded events and verdicts, after a confirm step. Only while the monitor is stopped. */
export function ResetControl() {
  const { status, refresh } = useStatus();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const running = status?.monitor.running ?? false;

  const reset = async () => {
    setBusy(true);
    setError(null);
    try {
      await post("/api/reset", {});
      setOpen(false);
      refresh();
      window.location.reload();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="relative">
      <Button
        variant="secondary"
        onClick={() => setOpen((v) => !v)}
        disabled={!status || running}
        title={running ? "Stop the monitor first" : undefined}
      >
        <RotateCcw size={14} strokeWidth={1.5} />
        Reset data
      </Button>
      {open && (
        <div className="absolute top-11 right-0 z-20 w-[380px] rounded-xl border border-line-strong bg-raised p-4 text-[13px] shadow-[0_8px_24px_rgba(0,0,0,0.35)]">
          <div className="text-ink">Delete all recorded data?</div>
          <p className="mt-2 text-ink-2">
            Clears events, LLM verdicts, scenario results, the overhead snapshot and the monitor log.
            Overhead benchmark runs are kept. This can&apos;t be undone.
          </p>
          {error && <p className="mt-2 text-neg">{error}</p>}
          <div className="mt-3 flex justify-end gap-2">
            <Button size="sm" variant="ghost" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button size="sm" variant="danger" onClick={reset} disabled={busy}>
              {busy ? "Deleting…" : "Delete data"}
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
