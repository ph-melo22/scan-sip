import Link from "next/link";
import type { ReactNode } from "react";
import { ApiError } from "@/lib/api";
import type { EngineStatus, ScanStatus, Severity } from "@/lib/types";

const cn = (...c: (string | false | undefined)[]) => c.filter(Boolean).join(" ");

export function Card({
  children,
  className,
  ...rest
}: { children: ReactNode; className?: string } & React.HTMLAttributes<HTMLElement>) {
  return (
    <section
      className={cn("min-w-0 rounded-lg border border-border bg-surface p-4", className)}
      {...rest}
    >
      {children}
    </section>
  );
}

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        <h1 className="truncate text-2xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-muted">{subtitle}</p>}
      </div>
      {actions && <div className="flex gap-2">{actions}</div>}
    </div>
  );
}

export function Loading({ label = "Loading…" }: { label?: string }) {
  return (
    <div role="status" aria-live="polite" className="py-10 text-center text-sm text-muted">
      {label}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: ApiError | Error; onRetry?: () => void }) {
  return (
    <div role="alert" className="rounded-lg border border-danger/50 bg-danger/10 p-4 text-sm">
      <p className="font-medium text-danger">Something went wrong</p>
      <p className="mt-1 text-text">{error.message}</p>
      {onRetry && (
        <button type="button" onClick={onRetry} className={buttonClass("secondary", "mt-3")}>
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  children,
  action,
}: {
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-dashed border-border px-6 py-10 text-center">
      <p className="font-medium">{title}</p>
      {children && <p className="mx-auto mt-1 max-w-md text-sm text-muted">{children}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function buttonClass(variant: "primary" | "secondary" | "danger" = "primary", extra = "") {
  const base =
    "inline-flex items-center justify-center rounded-md px-3 py-1.5 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50";
  const v = {
    primary: "bg-accent-strong text-white hover:bg-accent hover:text-slate-950",
    secondary: "border border-border bg-surface-2 text-text hover:border-accent",
    danger: "border border-danger/60 text-danger hover:bg-danger/10",
  }[variant];
  return cn(base, v, extra);
}

export function LinkButton({
  href,
  children,
  variant = "primary",
}: {
  href: string;
  children: ReactNode;
  variant?: "primary" | "secondary";
}) {
  return (
    <Link href={href} className={buttonClass(variant)}>
      {children}
    </Link>
  );
}

const SEVERITY_STYLE: Record<Severity, { glyph: string; cls: string }> = {
  critical: { glyph: "◆", cls: "border-rose-400/60 bg-rose-400/10 text-rose-300" },
  high: { glyph: "▲", cls: "border-orange-400/60 bg-orange-400/10 text-orange-300" },
  medium: { glyph: "■", cls: "border-amber-400/60 bg-amber-400/10 text-amber-300" },
  low: { glyph: "●", cls: "border-sky-400/60 bg-sky-400/10 text-sky-300" },
  info: { glyph: "ⓘ", cls: "border-slate-500/60 bg-slate-500/10 text-slate-300" },
  unknown: { glyph: "?", cls: "border-violet-400/60 bg-violet-400/10 text-violet-300" },
};

/** Icon + text label: severity is never conveyed by color alone. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEVERITY_STYLE[severity] ?? SEVERITY_STYLE.unknown;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-xs font-medium capitalize",
        s.cls,
      )}
    >
      <span aria-hidden="true">{s.glyph}</span>
      {severity}
    </span>
  );
}

const STATUS_STYLE: Record<string, { glyph: string; cls: string; label: string }> = {
  queued: { glyph: "…", cls: "text-muted border-border", label: "Queued" },
  running: { glyph: "↻", cls: "text-accent border-accent/60", label: "Running" },
  completed: { glyph: "✓", cls: "text-ok border-ok/50", label: "Completed" },
  completed_with_errors: {
    glyph: "!",
    cls: "text-warn border-warn/60",
    label: "Completed with errors",
  },
  failed: { glyph: "✕", cls: "text-danger border-danger/60", label: "Failed" },
  cancelled: { glyph: "–", cls: "text-muted border-border", label: "Cancelled" },
  skipped: { glyph: "–", cls: "text-muted border-border", label: "Skipped" },
  unavailable: { glyph: "∅", cls: "text-warn border-warn/60", label: "Unavailable" },
};

export function StatusBadge({ status }: { status: ScanStatus | EngineStatus }) {
  const s = STATUS_STYLE[status] ?? { glyph: "?", cls: "text-muted border-border", label: status };
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium",
        s.cls,
      )}
    >
      <span aria-hidden="true">{s.glyph}</span>
      {s.label}
    </span>
  );
}

export function formatDate(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString();
}

export function formatDuration(start: string | null, end: string | null): string {
  if (!start || !end) return "—";
  const ms = new Date(end).getTime() - new Date(start).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "—";
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
}
