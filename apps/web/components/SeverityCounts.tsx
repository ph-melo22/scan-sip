import { SEVERITIES, type Severity } from "@/lib/types";
import { SeverityBadge } from "./ui";

export function SeverityCounts({ counts }: { counts: Partial<Record<Severity, number>> }) {
  return (
    <ul className="flex flex-wrap gap-2" aria-label="Findings by severity">
      {SEVERITIES.map((s) => (
        <li key={s} className="flex items-center gap-2 rounded-md border border-border px-2 py-1">
          <SeverityBadge severity={s} />
          <span className="text-sm font-semibold" aria-label={`${counts[s] ?? 0} ${s} findings`}>
            {counts[s] ?? 0}
          </span>
        </li>
      ))}
    </ul>
  );
}
