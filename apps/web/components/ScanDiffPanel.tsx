"use client";

import { ApiError, api } from "@/lib/api";
import { useAsync } from "@/lib/hooks";
import type { Finding } from "@/lib/types";
import { Card, SeverityBadge } from "./ui";

/** New / fixed / unchanged findings against the previous finished scan of the project. */
export function ScanDiffPanel({ scanId }: { scanId: string }) {
  const diff = useAsync(() => api.getScanDiff(scanId), [scanId]);

  if (diff.loading && !diff.data) return null;
  // 404 = this is the first finished scan: there is nothing to compare with.
  if (diff.error instanceof ApiError && diff.error.status === 404) return null;
  if (diff.error) {
    return (
      <p role="alert" className="text-sm text-muted">
        Comparison with the previous scan is unavailable: {diff.error.message}
      </p>
    );
  }
  const d = diff.data;
  if (!d) return null;

  return (
    <Card aria-labelledby="diff-h" data-testid="scan-diff">
      <h2 id="diff-h" className="mb-2 text-sm font-semibold">
        Changes since the previous scan
      </h2>
      <dl className="grid grid-cols-3 gap-3 text-sm">
        <Count label="New" value={d.counts.new} />
        <Count label="Fixed" value={d.counts.fixed} />
        <Count label="Unchanged" value={d.counts.unchanged} />
      </dl>
      {!d.comparable && (
        <p className="mt-3 text-xs text-warn" data-testid="diff-not-comparable">
          At least one of the two scans was incomplete, so “fixed” may only mean “not analysed”.
        </p>
      )}
      <FindingList title="New findings" items={d.new} />
      <FindingList title="Fixed findings" items={d.fixed} />
      {d.truncated && (
        <p className="mt-2 text-xs text-muted">Lists are limited to the first 200 entries.</p>
      )}
    </Card>
  );
}

function Count({ label, value }: { label: string; value: number }) {
  return (
    <div>
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="text-xl font-semibold">{value}</dd>
    </div>
  );
}

function FindingList({ title, items }: { title: string; items: Finding[] }) {
  if (items.length === 0) return null;
  return (
    <details className="mt-3">
      <summary className="cursor-pointer text-sm text-accent">
        {title} ({items.length})
      </summary>
      <ul className="mt-2 grid gap-1 text-xs">
        {items.map((f) => (
          <li key={f.id} className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={f.severity} />
            <span>{f.title}</span>
            <span className="font-mono text-muted">
              {f.file_path}
              {f.line_start ? `:${f.line_start}` : ""}
            </span>
          </li>
        ))}
      </ul>
    </details>
  );
}
