"use client";

import { useState } from "react";
import { api } from "@/lib/api";
import { useAsync } from "@/lib/hooks";
import type { ComparisonItem, FindingChange, ScanDetail } from "@/lib/types";
import { Card, EmptyState, ErrorState, Loading, SeverityBadge, buttonClass, formatDate } from "./ui";

const PAGE_SIZE = 50;
const CHANGES: { value: FindingChange | ""; label: string }[] = [
  { value: "", label: "All" },
  { value: "new", label: "New" },
  { value: "fixed", label: "Fixed" },
  { value: "unchanged", label: "Unchanged" },
];

const CHANGE_STYLE: Record<FindingChange, string> = {
  new: "border-rose-400/60 bg-rose-400/10 text-rose-300",
  fixed: "border-ok/50 bg-ok/10 text-ok",
  unchanged: "border-border bg-surface-2 text-muted",
};

function ChangeBadge({ item }: { item: ComparisonItem }) {
  const label =
    item.change === "unchanged" && item.moved ? "Unchanged (moved)" : item.change;
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 text-xs font-medium capitalize ${CHANGE_STYLE[item.change]}`}
    >
      {label}
    </span>
  );
}

function location(item: ComparisonItem): string {
  const f = item.finding;
  if (item.change === "unchanged" && item.moved && item.baseline_line_start != null) {
    return `${f.file_path}:${item.baseline_line_start} → ${f.line_start ?? "—"}`;
  }
  return `${f.file_path}${f.line_start ? `:${f.line_start}` : ""}`;
}

/**
 * Diff between this scan and an earlier scan of the same project.
 * Findings are matched by fingerprint first; a finding whose line only
 * shifted is shown as "Unchanged (moved)" instead of fixed + new.
 */
export function ScanComparison({ scan }: { scan: ScanDetail }) {
  const [baselineId, setBaselineId] = useState("");
  const [change, setChange] = useState<FindingChange | "">("");
  const [offset, setOffset] = useState(0);

  const scans = useAsync(() => api.listScans({ projectId: scan.project_id, limit: 200 }), [
    scan.project_id,
  ]);
  const candidates = (scans.data?.items ?? []).filter(
    (s) =>
      s.id !== scan.id &&
      Date.parse(s.created_at) <= Date.parse(scan.created_at) &&
      (s.status === "completed" || s.status === "completed_with_errors"),
  );

  const comparison = useAsync(
    () =>
      baselineId
        ? api.compareScans(scan.id, {
            baselineId,
            change,
            limit: PAGE_SIZE,
            offset,
          })
        : Promise.resolve(null),
    [scan.id, baselineId, change, offset],
  );

  const data = comparison.data;
  const summary = data?.summary;
  const countFor = (value: FindingChange | "") =>
    value === ""
      ? (summary?.new ?? 0) + (summary?.fixed ?? 0) + (summary?.unchanged ?? 0)
      : (summary?.[value] ?? 0);

  return (
    <section aria-labelledby="compare-h">
      <h2 id="compare-h" className="mb-2 text-sm font-semibold">
        Compare with an earlier scan
      </h2>
      <p className="mb-3 text-xs text-muted">
        Findings are matched by tool, rule and file. A finding whose line only shifted is shown as
        unchanged (moved), not as fixed + new.
      </p>

      {scans.error ? (
        <ErrorState error={scans.error} onRetry={scans.reload} />
      ) : scans.loading && !scans.data ? (
        <Loading label="Loading earlier scans…" />
      ) : candidates.length === 0 ? (
        <p className="text-sm text-muted">
          No earlier finished scan for this project yet — run another scan to compare against this
          one.
        </p>
      ) : (
        <>
          <div className="mb-3">
            <label htmlFor="compare-baseline" className="mb-1 block text-xs text-muted">
              Baseline scan
            </label>
            <select
              id="compare-baseline"
              value={baselineId}
              onChange={(e) => {
                setBaselineId(e.target.value);
                setChange("");
                setOffset(0);
              }}
              className="rounded-md border border-border bg-bg px-2 py-1.5 text-sm"
            >
              <option value="">Select an earlier scan…</option>
              {candidates.map((s) => (
                <option key={s.id} value={s.id}>
                  {formatDate(s.started_at ?? s.created_at)} · {s.status} ·{" "}
                  {s.summary?.total_findings ?? "—"} findings
                </option>
              ))}
            </select>
          </div>

          {baselineId && comparison.error && (
            <ErrorState error={comparison.error} onRetry={comparison.reload} />
          )}
          {baselineId && comparison.loading && !data && <Loading label="Loading comparison…" />}

          {data && summary && (
            <>
              {!summary.comparison_complete && (
                <div
                  role="alert"
                  className="mb-4 rounded-lg border border-warn/60 bg-warn/10 p-4 text-sm"
                  data-testid="compare-incomplete-notice"
                >
                  <p className="font-medium text-warn">Comparison is partial</p>
                  <p className="mt-1">
                    Only engines completed in both scans are compared (
                    {summary.engines_compared.join(", ") || "none"}). Findings from other engines
                    are excluded, not counted as new or fixed. Incomplete:{" "}
                    {[
                      ...summary.baseline_incomplete_engines.map((e) => `${e} (baseline)`),
                      ...summary.current_incomplete_engines.map((e) => `${e} (this scan)`),
                    ].join(", ") || "—"}
                    .
                  </p>
                </div>
              )}

              <div className="mb-3 flex flex-wrap gap-2" role="group" aria-label="Change filter">
                {CHANGES.map((c) => (
                  <button
                    key={c.value || "all"}
                    type="button"
                    aria-pressed={change === c.value}
                    onClick={() => {
                      setChange(c.value);
                      setOffset(0);
                    }}
                    className={buttonClass(change === c.value ? "primary" : "secondary")}
                  >
                    {c.label} ({countFor(c.value)})
                  </button>
                ))}
                {summary.moved > 0 && (
                  <span className="self-center text-xs text-muted">
                    {summary.moved} unchanged {summary.moved === 1 ? "finding" : "findings"} moved
                    line
                  </span>
                )}
              </div>

              {data.items.length > 0 ? (
                <Card className="overflow-x-auto p-0">
                  <table className="w-full text-left text-sm">
                    <caption className="sr-only">Scan comparison</caption>
                    <thead className="text-xs uppercase tracking-wide text-muted">
                      <tr>
                        <th className="px-3 py-2 font-medium">Change</th>
                        <th className="px-3 py-2 font-medium">Severity</th>
                        <th className="px-3 py-2 font-medium">Rule</th>
                        <th className="px-3 py-2 font-medium">Location</th>
                        <th className="px-3 py-2 font-medium">Tool</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                      {data.items.map((item) => (
                        <tr key={`${item.change}-${item.finding.id}`}>
                          <td className="px-3 py-2">
                            <ChangeBadge item={item} />
                          </td>
                          <td className="px-3 py-2">
                            <SeverityBadge severity={item.finding.severity} />
                          </td>
                          <td className="max-w-64 px-3 py-2">
                            <span className="block truncate" title={item.finding.rule_id}>
                              {item.finding.title}
                            </span>
                          </td>
                          <td className="px-3 py-2 font-mono text-xs text-muted">
                            {location(item)}
                          </td>
                          <td className="px-3 py-2 text-muted">{item.finding.tool}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <div className="flex items-center justify-between border-t border-border px-3 py-2 text-xs text-muted">
                    <span>
                      {data.total === 0
                        ? "0"
                        : `${offset + 1}–${offset + data.items.length} of ${data.total}`}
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
                        disabled={offset + PAGE_SIZE >= data.total}
                        onClick={() => setOffset(offset + PAGE_SIZE)}
                      >
                        Next
                      </button>
                    </span>
                  </div>
                </Card>
              ) : (
                <EmptyState title="No findings in this category">
                  {change
                    ? "No findings have this change status between the two scans."
                    : "The compared engines reported no findings in either scan."}
                </EmptyState>
              )}
            </>
          )}
        </>
      )}
    </section>
  );
}
