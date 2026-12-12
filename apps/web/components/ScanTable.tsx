import Link from "next/link";
import type { Scan } from "@/lib/types";
import { StatusBadge, formatDate, formatDuration } from "./ui";

export function ScanTable({ scans, showProject = true }: { scans: Scan[]; showProject?: boolean }) {
  return (
    <div className="relative overflow-x-auto">
      <table className="w-full text-left text-sm">
        <caption className="sr-only">Scans</caption>
        <thead className="text-xs uppercase tracking-wide text-muted">
          <tr>
            {showProject && <th className="py-2 pr-4 font-medium">Project</th>}
            <th className="py-2 pr-4 font-medium">Status</th>
            <th className="py-2 pr-4 font-medium">Started</th>
            <th className="py-2 pr-4 font-medium">Duration</th>
            <th className="py-2 pr-4 font-medium">Findings</th>
            <th className="py-2 font-medium">
              <span className="sr-only">Open</span>
            </th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {scans.map((s) => (
            <tr key={s.id}>
              {showProject && <td className="py-2 pr-4">{s.project_name ?? "—"}</td>}
              <td className="py-2 pr-4">
                <StatusBadge status={s.status} />
              </td>
              <td className="py-2 pr-4 text-muted">{formatDate(s.started_at ?? s.created_at)}</td>
              <td className="py-2 pr-4 text-muted">{formatDuration(s.started_at, s.finished_at)}</td>
              <td className="py-2 pr-4">{s.summary?.total_findings ?? "—"}</td>
              <td className="py-2 text-right">
                <Link
                  href={`/scans/${s.id}`}
                  className="text-accent hover:underline"
                  aria-label={`View scan from ${formatDate(s.started_at ?? s.created_at)}`}
                >
                  View
                </Link>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
