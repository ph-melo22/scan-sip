"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { api } from "@/lib/api";
import { useAsync } from "@/lib/hooks";
import { isActive } from "@/lib/types";
import { ScanTable } from "./ScanTable";
import { SeverityCounts } from "./SeverityCounts";
import {
  Card,
  EmptyState,
  ErrorState,
  Loading,
  PageHeader,
  StatusBadge,
  buttonClass,
} from "./ui";

export function ProjectDetailView({ id }: { id: string }) {
  const router = useRouter();
  const project = useAsync(() => api.getProject(id), [id]);
  const scans = useAsync(
    () => api.listScans({ projectId: id, limit: 25 }),
    [id],
    (d) => (d?.items.some((s) => isActive(s.status)) ? 1500 : null),
  );
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const latest = scans.data?.items[0];
  const scanActive = !!latest && isActive(latest.status);

  async function startScan() {
    setActionError(null);
    setBusy(true);
    try {
      await api.startScan(id);
      scans.reload();
    } catch (e) {
      setActionError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (
      !window.confirm(
        "Delete this project from Scan-SIP? Its scan history and findings will be removed. Your source files are not touched.",
      )
    )
      return;
    try {
      await api.deleteProject(id);
      router.push("/projects");
    } catch (e) {
      setActionError((e as Error).message);
    }
  }

  if (project.error) return <ErrorState error={project.error} onRetry={project.reload} />;
  if (project.loading && !project.data) return <Loading />;
  if (!project.data) return null;

  return (
    <>
      <PageHeader
        title={project.data.name}
        subtitle={
          <>
            <Link href="/projects" className="text-accent underline underline-offset-2">
              Projects
            </Link>{" "}
            / <span className="font-mono">{project.data.relative_path}</span>
          </>
        }
        actions={
          <>
            <button
              type="button"
              onClick={startScan}
              disabled={busy || scanActive}
              className={buttonClass("primary")}
            >
              {scanActive ? "Scan in progress…" : busy ? "Starting…" : "Start scan"}
            </button>
            <button type="button" onClick={remove} className={buttonClass("danger")}>
              Delete
            </button>
          </>
        }
      />
      {actionError && (
        <p role="alert" className="mb-4 text-sm text-danger">
          {actionError}
        </p>
      )}

      <div className="grid grid-cols-1 gap-4">
        <Card aria-labelledby="latest-scan">
          <h2 id="latest-scan" className="mb-3 text-sm font-semibold">
            Latest scan
          </h2>
          {scans.error ? (
            <ErrorState error={scans.error} onRetry={scans.reload} />
          ) : !latest ? (
            scans.loading ? (
              <Loading />
            ) : (
              <EmptyState title="No scans yet">Start a scan to analyse this project.</EmptyState>
            )
          ) : (
            <div className="grid gap-3">
              <div className="flex flex-wrap items-center gap-3">
                <StatusBadge status={latest.status} />
                <Link href={`/scans/${latest.id}`} className="text-sm text-accent hover:underline">
                  Open scan details
                </Link>
              </div>
              {latest.summary?.analysis_complete === false && (
                <p className="text-sm text-warn">
                  Incomplete analysis: {latest.summary.incomplete_engines?.join(", ")} did not
                  complete. Absence of findings is not a clean result.
                </p>
              )}
              {latest.summary?.severity_counts && (
                <SeverityCounts counts={latest.summary.severity_counts} />
              )}
              {latest.error_message && <p className="text-sm text-danger">{latest.error_message}</p>}
            </div>
          )}
        </Card>

        <Card aria-labelledby="history">
          <h2 id="history" className="mb-2 text-sm font-semibold">
            Scan history
          </h2>
          {scans.data && scans.data.items.length > 0 ? (
            <ScanTable scans={scans.data.items} showProject={false} />
          ) : (
            <p className="text-sm text-muted">Nothing here yet.</p>
          )}
        </Card>
      </div>
    </>
  );
}
