"use client";

import Link from "next/link";
import { useState } from "react";
import { api } from "@/lib/api";
import { useAsync } from "@/lib/hooks";
import {
  type Finding,
  SEVERITIES,
  type Severity,
  TRIAGE_LABEL,
  type TriageStatus,
  isActive,
} from "@/lib/types";
import { ScanDiffPanel } from "./ScanDiffPanel";
import { SeverityCounts } from "./SeverityCounts";
import {
  Card,
  EmptyState,
  ErrorState,
  Loading,
  PageHeader,
  SeverityBadge,
  StatusBadge,
  buttonClass,
  formatDate,
  formatDuration,
} from "./ui";

const PAGE_SIZE = 50;

export function ScanDetailView({ id }: { id: string }) {
  const scan = useAsync(
    () => api.getScan(id),
    [id],
    (d) => (d && isActive(d.status) ? 1500 : null),
  );
  const [severity, setSeverity] = useState<Severity | "">("");
  const [tool, setTool] = useState("");
  const [engine, setEngine] = useState("");
  const [triage, setTriage] = useState<"" | "open" | "triaged">("");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [cancelError, setCancelError] = useState<string | null>(null);

  const cancel = async () => {
    setCancelling(true);
    setCancelError(null);
    try {
      await api.cancelScan(id);
      scan.reload();
    } catch (e) {
      setCancelError(e instanceof Error ? e.message : "Could not cancel the scan.");
    } finally {
      setCancelling(false);
    }
  };

  const finished = !!scan.data && !isActive(scan.data.status);
  const findings = useAsync(
    () =>
      finished
        ? api.listFindings(id, { severity, tool, engine, triage, limit: PAGE_SIZE, offset })
        : Promise.resolve(null),
    [id, finished, severity, tool, engine, triage, offset],
  );

  if (scan.error) return <ErrorState error={scan.error} onRetry={scan.reload} />;
  if (scan.loading && !scan.data) return <Loading label="Loading scan…" />;
  const s = scan.data;
  if (!s) return null;

  const incomplete = s.engine_runs.filter((r) => r.status !== "completed");
  const total = findings.data?.total ?? 0;
  const resetPage = () => {
    setOffset(0);
    setSelected(null);
  };

  return (
    <>
      <PageHeader
        title="Scan"
        subtitle={
          <>
            <Link href={`/projects/${s.project_id}`} className="text-accent underline underline-offset-2">
              {s.project_name ?? "Project"}
            </Link>{" "}
            · started {formatDate(s.started_at ?? s.created_at)} · duration{" "}
            {formatDuration(s.started_at, s.finished_at)}
          </>
        }
        actions={
          <>
            {isActive(s.status) && (
              <button
                type="button"
                className={buttonClass("danger")}
                onClick={cancel}
                disabled={cancelling}
              >
                {cancelling ? "Cancelling…" : "Cancel scan"}
              </button>
            )}
            {finished && (
              <>
                <a
                  className={buttonClass("secondary")}
                  href={api.exportUrl(s.id, "sarif")}
                  download
                  title="SARIF 2.1.0 — importable into GitHub code scanning"
                >
                  Export SARIF
                </a>
                <a className={buttonClass("secondary")} href={api.exportUrl(s.id, "json")} download>
                  Export JSON
                </a>
              </>
            )}
            <StatusBadge status={s.status} />
          </>
        }
      />

      {cancelError && (
        <p role="alert" className="mb-4 rounded border border-danger/50 bg-danger/10 p-3 text-sm">
          {cancelError}
        </p>
      )}

      {isActive(s.status) && <Loading label="Scan in progress — this page updates automatically." />}

      {s.error_message && (
        <p role="alert" className="mb-4 rounded border border-danger/50 bg-danger/10 p-3 text-sm">
          {s.error_message}
        </p>
      )}

      {finished && incomplete.length > 0 && (
        <div
          role="alert"
          className="mb-4 rounded-lg border border-warn/60 bg-warn/10 p-4 text-sm"
          data-testid="incomplete-notice"
        >
          <p className="font-medium text-warn">Analysis is incomplete</p>
          <p className="mt-1">
            {incomplete.map((r) => `${r.engine} (${r.status})`).join(", ")} did not complete. The
            findings below cover only the engines that ran. <strong>This is not a clean result</strong>{" "}
            and must not be read as “secure”.
          </p>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4">
        <section aria-labelledby="engines">
          <h2 id="engines" className="mb-2 text-sm font-semibold">
            Engines
          </h2>
          <ul className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {s.engine_runs.length === 0 && (
              <li className="text-sm text-muted">No engine results recorded.</li>
            )}
            {s.engine_runs.map((r) => (
              <li key={r.engine}>
                <Card className="h-full">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-sm">{r.engine}</span>
                    <StatusBadge status={r.status} />
                  </div>
                  <dl className="mt-2 grid grid-cols-2 gap-x-2 text-xs text-muted">
                    <dt>Findings</dt>
                    <dd className="text-text">{r.finding_count}</dd>
                    <dt>Version</dt>
                    <dd className="text-text">{r.tool_version ?? "—"}</dd>
                    <dt>Duration</dt>
                    <dd className="text-text">{r.duration_ms != null ? `${r.duration_ms} ms` : "—"}</dd>
                  </dl>
                  {r.message && <p className="mt-2 text-xs text-muted">{r.message}</p>}
                </Card>
              </li>
            ))}
          </ul>
        </section>

        {finished && s.summary.severity_counts && (
          <section aria-labelledby="severity">
            <h2 id="severity" className="mb-2 text-sm font-semibold">
              Findings by severity
            </h2>
            <SeverityCounts counts={s.summary.severity_counts} />
          </section>
        )}

        {finished && <ScanDiffPanel scanId={s.id} />}

        {finished && s.summary.engineering && s.summary.engineering.file_count !== undefined && (
          <Card aria-labelledby="eng-summary">
            <h2 id="eng-summary" className="mb-2 text-sm font-semibold">
              Repository summary
            </h2>
            <dl className="grid grid-cols-2 gap-3 text-sm sm:grid-cols-4">
              <Metric label="Files analysed" value={s.summary.engineering.file_count} />
              <Metric label="TODO" value={s.summary.engineering.todo_count} />
              <Metric label="FIXME" value={s.summary.engineering.fixme_count} />
              <Metric label="Large files" value={s.summary.engineering.large_file_count} />
            </dl>
            {s.summary.engineering.extension_counts && (
              <p className="mt-3 text-xs text-muted">
                Extensions:{" "}
                {Object.entries(s.summary.engineering.extension_counts)
                  .slice(0, 8)
                  .map(([ext, n]) => `${ext} ${n}`)
                  .join(" · ") || "—"}
              </p>
            )}
            {s.summary.engineering.skipped &&
              Object.keys(s.summary.engineering.skipped).length > 0 && (
                <p className="mt-1 text-xs text-muted">
                  Skipped:{" "}
                  {Object.entries(s.summary.engineering.skipped)
                    .map(([k, n]) => `${k.replace("_", " ")} ${n}`)
                    .join(" · ")}
                </p>
              )}
          </Card>
        )}

        {finished && (
          <section aria-labelledby="findings-h">
            <h2 id="findings-h" className="mb-2 text-sm font-semibold">
              Findings
            </h2>
            <div className="mb-3 flex flex-wrap items-end gap-3">
              <Filter label="Severity" value={severity} onChange={(v) => { setSeverity(v as Severity | ""); resetPage(); }}>
                <option value="">All</option>
                {SEVERITIES.map((x) => (
                  <option key={x} value={x}>
                    {x}
                  </option>
                ))}
              </Filter>
              <Filter label="Tool" value={tool} onChange={(v) => { setTool(v); resetPage(); }}>
                <option value="">All</option>
                {["semgrep", "gitleaks", "scan-engineering"].map((x) => (
                  <option key={x} value={x}>
                    {x}
                  </option>
                ))}
              </Filter>
              <Filter label="Triage" value={triage} onChange={(v) => { setTriage(v as "" | "open" | "triaged"); resetPage(); }}>
                <option value="">All</option>
                <option value="open">Open (not triaged)</option>
                <option value="triaged">Triaged</option>
              </Filter>
              <Filter label="Engine" value={engine} onChange={(v) => { setEngine(v); resetPage(); }}>
                <option value="">All</option>
                <option value="security">security</option>
                <option value="engineering">engineering</option>
              </Filter>
            </div>

            {findings.error ? (
              <ErrorState error={findings.error} onRetry={findings.reload} />
            ) : findings.loading && !findings.data ? (
              <Loading label="Loading findings…" />
            ) : findings.data && findings.data.items.length > 0 ? (
              <div className="grid gap-4 lg:grid-cols-[1fr_24rem]">
                <Card className="relative overflow-x-auto p-0">
                  <table className="w-full text-left text-sm">
                    <caption className="sr-only">Findings</caption>
                    <thead className="text-xs uppercase tracking-wide text-muted">
                      <tr>
                        <th className="px-3 py-2 font-medium">Severity</th>
                        <th className="px-3 py-2 font-medium">Rule</th>
                        <th className="hidden px-3 py-2 font-medium sm:table-cell">Location</th>
                        <th className="hidden px-3 py-2 font-medium sm:table-cell">Tool</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                      {findings.data.items.map((f) => (
                        <tr
                          key={f.id}
                          className={selected?.id === f.id ? "bg-surface-2" : undefined}
                        >
                          <td className="px-3 py-2">
                            <SeverityBadge severity={f.severity} />
                          </td>
                          <td className="max-w-64 px-3 py-2 sm:max-w-80">
                            <button
                              type="button"
                              onClick={() => setSelected(f)}
                              aria-pressed={selected?.id === f.id}
                              className="block max-w-full truncate text-left text-accent hover:underline"
                              title={f.rule_id}
                            >
                              {f.title}
                            </button>
                            {f.triage && (
                              <span className="mt-0.5 inline-block rounded border border-border px-1.5 text-xs text-muted">
                                {TRIAGE_LABEL[f.triage.status]}
                              </span>
                            )}
                            {/* narrow screens: the Location/Tool columns are hidden, show it here */}
                            <span className="mt-0.5 block truncate font-mono text-xs text-muted sm:hidden">
                              {f.file_path}
                              {f.line_start ? `:${f.line_start}` : ""} · {f.tool}
                            </span>
                          </td>
                          <td className="hidden px-3 py-2 font-mono text-xs text-muted sm:table-cell">
                            {f.file_path}
                            {f.line_start ? `:${f.line_start}` : ""}
                          </td>
                          <td className="hidden px-3 py-2 text-muted sm:table-cell">{f.tool}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <div className="flex items-center justify-between border-t border-border px-3 py-2 text-xs text-muted">
                    <span>
                      {offset + 1}–{offset + findings.data.items.length} of {total}
                    </span>
                    <span className="flex gap-2">
                      <button
                        type="button"
                        className={buttonClass("secondary")}
                        disabled={offset === 0}
                        onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                      >
                        Previous
                      </button>
                      <button
                        type="button"
                        className={buttonClass("secondary")}
                        disabled={offset + PAGE_SIZE >= total}
                        onClick={() => setOffset(offset + PAGE_SIZE)}
                      >
                        Next
                      </button>
                    </span>
                  </div>
                </Card>
                <FindingDetail
                  scanId={id}
                  finding={selected}
                  onChanged={(updated) => {
                    setSelected(updated);
                    findings.reload();
                  }}
                />
              </div>
            ) : (
              <EmptyState title="No findings match">
                {incomplete.length > 0
                  ? "No findings were reported by the engines that completed. Some engines did not run, so this is not a clean result."
                  : severity || tool || engine
                    ? "Try clearing the filters."
                    : "The engines that ran reported no findings."}
              </EmptyState>
            )}
          </section>
        )}
      </div>
    </>
  );
}

function Metric({ label, value }: { label: string; value: number | undefined }) {
  return (
    <div>
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="text-xl font-semibold">{value ?? "—"}</dd>
    </div>
  );
}

function Filter({
  label,
  value,
  onChange,
  children,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  children: React.ReactNode;
}) {
  const id = `filter-${label.toLowerCase()}`;
  return (
    <div>
      <label htmlFor={id} className="mb-1 block text-xs text-muted">
        {label}
      </label>
      <select
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="rounded-md border border-border bg-bg px-2 py-1.5 text-sm"
      >
        {children}
      </select>
    </div>
  );
}

function FindingDetail({
  scanId,
  finding: f,
  onChanged,
}: {
  scanId: string;
  finding: Finding | null;
  onChanged: (updated: Finding) => void;
}) {
  return (
    <Card aria-label="Finding detail" className="h-fit lg:sticky lg:top-4">
      {!f ? (
        <p className="text-sm text-muted">Select a finding to see its details.</p>
      ) : (
        <div className="grid gap-3 text-sm">
          <div className="flex items-center justify-between gap-2">
            <h3 className="font-semibold">{f.title}</h3>
            <SeverityBadge severity={f.severity} />
          </div>
          <Detail label="Rule" mono>
            {f.rule_id}
          </Detail>
          <Detail label="Location" mono>
            {f.file_path}
            {f.line_start ? `:${f.line_start}${f.line_end && f.line_end !== f.line_start ? `-${f.line_end}` : ""}` : ""}
          </Detail>
          <Detail label="Tool">{f.tool}</Detail>
          {f.description && <Detail label="Description">{f.description}</Detail>}
          {f.evidence && (
            <Detail label="Evidence (redacted)" mono>
              {f.evidence}
            </Detail>
          )}
          {f.remediation && <Detail label="Remediation">{f.remediation}</Detail>}
          <TriageControls key={f.id} scanId={scanId} finding={f} onChanged={onChanged} />
        </div>
      )}
    </Card>
  );
}

function Detail({
  label,
  mono,
  children,
}: {
  label: string;
  mono?: boolean;
  children: React.ReactNode;
}) {
  return (
    <div>
      <p className="text-xs uppercase tracking-wide text-muted">{label}</p>
      <p className={`break-words ${mono ? "font-mono text-xs" : ""}`}>{children}</p>
    </div>
  );
}

function TriageControls({
  scanId,
  finding: f,
  onChanged,
}: {
  scanId: string;
  finding: Finding;
  onChanged: (updated: Finding) => void;
}) {
  const [note, setNote] = useState(f.triage?.note ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async (action: () => Promise<Finding["triage"]>) => {
    setBusy(true);
    setError(null);
    try {
      onChanged({ ...f, triage: await action() });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not save the decision.");
    } finally {
      setBusy(false);
    }
  };
  const mark = (status: TriageStatus) => run(() => api.setTriage(scanId, f.id, status, note));
  const clear = () =>
    run(async () => {
      await api.clearTriage(scanId, f.id);
      setNote("");
      return null;
    });

  return (
    <div className="border-t border-border pt-3">
      <p className="text-xs uppercase tracking-wide text-muted">Triage</p>
      {f.triage ? (
        <p className="mt-1" data-testid="triage-current">
          {TRIAGE_LABEL[f.triage.status]}
          {f.triage.note ? ` — ${f.triage.note}` : ""}
        </p>
      ) : (
        <p className="mt-1 text-muted">Not triaged.</p>
      )}
      <label htmlFor="triage-note" className="mt-2 block text-xs text-muted">
        Note (optional, max 500 characters; do not paste secrets)
      </label>
      <textarea
        id="triage-note"
        value={note}
        maxLength={500}
        rows={2}
        onChange={(e) => setNote(e.target.value)}
        className="mt-1 w-full rounded-md border border-border bg-bg px-2 py-1.5 text-sm"
      />
      <div className="mt-2 flex flex-wrap gap-2">
        <button type="button" className={buttonClass("secondary")} disabled={busy} onClick={() => mark("false_positive")}>
          False positive
        </button>
        <button type="button" className={buttonClass("secondary")} disabled={busy} onClick={() => mark("accepted_risk")}>
          Accept risk
        </button>
        {f.triage && (
          <button type="button" className={buttonClass("danger")} disabled={busy} onClick={clear}>
            Clear
          </button>
        )}
      </div>
      <p className="mt-2 text-xs text-muted">
        Applies to this finding (rule, file, line) in every scan of the project.
      </p>
      {error && (
        <p role="alert" className="mt-2 text-xs text-danger">
          {error}
        </p>
      )}
    </div>
  );
}
