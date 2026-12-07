import type { ButtonHTMLAttributes, ReactNode } from "react";

export function cx(...parts: (string | false | null | undefined)[]) {
  return parts.filter(Boolean).join(" ");
}

/* ── page structure ───────────────────────────────────────────── */

export function PageHeader({
  title,
  meta,
  actions,
}: {
  title: string;
  meta?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="flex min-h-16 flex-wrap items-center justify-between gap-4 border-b border-line px-8 py-4">
      <div className="min-w-0">
        <h1 className="text-[22px] leading-7 font-medium">{title}</h1>
        {meta && <p className="mt-1 text-[13px] text-ink-2">{meta}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </header>
  );
}

export function Panel({
  title,
  meta,
  actions,
  children,
  className,
  flush,
}: {
  title?: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  flush?: boolean;
}) {
  return (
    <section className={cx("rounded-xl border border-line bg-card", className)}>
      {(title || actions) && (
        <div className="flex min-h-12 items-center justify-between gap-4 border-b border-line px-5 py-3">
          <div className="flex min-w-0 items-baseline gap-3">
            {title && <h2 className="text-[14px] font-medium">{title}</h2>}
            {meta && <span className="truncate text-[12px] text-ink-3">{meta}</span>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className={flush ? "" : "p-5"}>{children}</div>
    </section>
  );
}

export function Stat({
  label,
  value,
  sub,
  tone,
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  tone?: "accent" | "neg";
}) {
  return (
    <div className="rounded-xl border border-line bg-card px-5 py-4">
      <div className="text-[13px] text-ink-2">{label}</div>
      <div
        className={cx(
          "tabular mt-2 text-[28px] leading-8 font-medium",
          tone === "accent" && "text-accent",
          tone === "neg" && "text-neg",
        )}
      >
        {value}
      </div>
      {sub && <div className="tabular mt-2 text-[12px] text-ink-3">{sub}</div>}
    </div>
  );
}

/* ── controls ─────────────────────────────────────────────────── */

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "sm" | "md";
};

export function Button({ variant = "secondary", size = "md", className, ...rest }: ButtonProps) {
  return (
    <button
      {...rest}
      className={cx(
        "inline-flex items-center justify-center gap-2 rounded-lg font-medium whitespace-nowrap",
        "transition-[background-color,border-color,color,opacity,transform] duration-150 ease-[var(--ease-out)]",
        "active:scale-[0.98] disabled:pointer-events-none disabled:opacity-40",
        size === "md" ? "h-9 px-4 text-[13px]" : "h-8 px-3 text-[13px]",
        variant === "primary" &&
          "bg-accent text-accent-ink shadow-[inset_0_1px_0_rgba(255,255,255,0.25)] hover:bg-[#f5c062]",
        variant === "secondary" &&
          "border border-line-strong bg-raised text-ink shadow-[inset_0_1px_0_rgba(255,255,255,0.06)] hover:bg-[#2a2a2d]",
        variant === "ghost" && "text-ink-2 hover:bg-raised hover:text-ink",
        variant === "danger" && "border border-line-strong bg-raised text-neg hover:bg-neg-soft",
        className,
      )}
    />
  );
}

export function Segmented<T extends string>({
  value,
  options,
  onChange,
  label,
}: {
  value: T;
  options: { value: T; label: ReactNode }[];
  onChange: (v: T) => void;
  label: string;
}) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex h-8 rounded-lg border border-line bg-sunk p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          role="radio"
          aria-checked={value === o.value}
          onClick={() => onChange(o.value)}
          className={cx(
            "rounded-md px-3 text-[12px] transition-colors duration-150",
            value === o.value
              ? "bg-raised text-ink shadow-[inset_0_1px_0_rgba(255,255,255,0.08)]"
              : "text-ink-3 hover:text-ink-2",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Input(props: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      {...props}
      className={cx(
        "h-8 rounded-lg border border-line bg-sunk px-3 text-[13px] text-ink placeholder:text-ink-3",
        "transition-colors duration-150 hover:border-line-strong focus:border-line-strong focus:outline-none",
        props.className,
      )}
    />
  );
}

export function Keycap({ children }: { children: ReactNode }) {
  return (
    <kbd className="inline-flex h-5 min-w-5 items-center justify-center rounded border border-line-strong bg-raised px-1 font-mono text-[11px] text-ink-2">
      {children}
    </kbd>
  );
}

/* ── signature: event channels, labelled like scope inputs ────── */

const CH: Record<string, { label: string; color: string }> = {
  EXEC: { label: "EXEC", color: "var(--color-ch-exec)" },
  OPEN: { label: "OPEN", color: "var(--color-ch-open)" },
  NET_TCP: { label: "NET", color: "var(--color-ch-net)" },
  FORK: { label: "FORK", color: "var(--color-ch-fork)" },
  EXIT: { label: "EXIT", color: "var(--color-ch-exit)" },
};

export function channelColor(ch: string) {
  return CH[ch]?.color ?? "var(--color-ink-3)";
}

export function channelLabel(ch: string) {
  return CH[ch]?.label ?? ch;
}

export function ChannelTag({ ch, dim }: { ch: string; dim?: boolean }) {
  return (
    <span
      className={cx(
        "inline-flex h-5 w-[52px] shrink-0 items-center gap-1.5 rounded border border-line bg-sunk pl-1.5 font-mono text-[11px]",
        dim ? "text-ink-3" : "text-ink-2",
      )}
    >
      <span className="h-2.5 w-0.5 rounded-full" style={{ background: channelColor(ch) }} />
      {channelLabel(ch)}
    </span>
  );
}

/* ── status ───────────────────────────────────────────────────── */

export function StatusDot({ state }: { state: "live" | "idle" | "bad" }) {
  return (
    <span className="relative inline-flex size-2 shrink-0">
      {state === "live" && (
        <span className="absolute inset-0 animate-ping rounded-full bg-pos opacity-40 [animation-duration:2s]" />
      )}
      <span
        className={cx(
          "relative inline-flex size-2 rounded-full",
          state === "live" && "bg-pos",
          state === "idle" && "bg-ink-3",
          state === "bad" && "bg-neg",
        )}
      />
    </span>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-start gap-2 px-5 py-10">
      <div className="text-[14px] font-medium">{title}</div>
      {children && <div className="max-w-[60ch] text-[13px] text-ink-2">{children}</div>}
    </div>
  );
}

export function Code({ children }: { children: ReactNode }) {
  return (
    <code className="rounded border border-line bg-sunk px-1.5 py-0.5 font-mono text-[12px] text-ink">
      {children}
    </code>
  );
}

/* ── verdict rule: local scorer vs LLM on one 0–100 scale ─────── */

export function ScoreRule({
  local,
  llm,
  threshold,
}: {
  local: number;
  llm: number | null;
  threshold: number;
}) {
  const high = (llm ?? local) >= 70;
  return (
    <div className="w-full" aria-label={`Local score ${local}, LLM score ${llm ?? "none"}`}>
      <div className="relative h-6">
        <div className="absolute top-3 right-0 left-0 h-px bg-line-strong" />
        <div
          className="absolute top-2 h-2 w-px bg-ink-3"
          style={{ left: `${threshold}%` }}
          title={`Local threshold ${threshold}`}
        />
        <div
          className="absolute top-1 h-4 w-0.5 -translate-x-1/2 rounded-full bg-ink-2"
          style={{ left: `${local}%` }}
        />
        {llm !== null && (
          <div
            className={cx("absolute top-0.5 size-3 -translate-x-1/2 translate-y-0.5 rounded-full border-2 border-card", high ? "bg-neg" : "bg-ink")}
            style={{ left: `${llm}%` }}
          />
        )}
      </div>
      <div className="flex justify-between font-mono text-[11px] text-ink-3">
        <span>0</span>
        <span>100</span>
      </div>
    </div>
  );
}

/* ── ranked list with thin bars ───────────────────────────────── */

export function BarRow({
  label,
  value,
  max,
  display,
  color,
}: {
  label: ReactNode;
  value: number;
  max: number;
  display: ReactNode;
  color?: string;
}) {
  return (
    <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1.5 py-2">
      <div className="min-w-0 truncate text-[13px]">{label}</div>
      <div className="tabular text-right font-mono text-[12px] text-ink-2">{display}</div>
      <div className="col-span-2 h-1 rounded-full bg-raised">
        <div
          className="h-1 rounded-full"
          style={{
            width: `${max > 0 ? Math.max((value / max) * 100, value > 0 ? 1.5 : 0) : 0}%`,
            background: color ?? "var(--color-ink-3)",
          }}
        />
      </div>
    </div>
  );
}
