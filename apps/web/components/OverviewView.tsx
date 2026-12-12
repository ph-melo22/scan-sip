"use client";

import { api } from "@/lib/api";
import { useAsync } from "@/lib/hooks";
import { isActive } from "@/lib/types";
import { ScanTable } from "./ScanTable";
import { Card, EmptyState, ErrorState, Loading, LinkButton, PageHeader } from "./ui";

export function OverviewView() {
  const projects = useAsync(() => api.listProjects(1), []);
  const scans = useAsync(
    () => api.listScans({ limit: 10 }),
    [],
    (d) => (d?.items.some((s) => isActive(s.status)) ? 2000 : null),
  );

  const error = projects.error ?? scans.error;
  const loading = (projects.loading && !projects.data) || (scans.loading && !scans.data);

  return (
    <>
      <PageHeader
        title="Overview"
        subtitle="Projects registered in your local scan workspace and their recent scans."
        actions={<LinkButton href="/projects">Add project</LinkButton>}
      />
      {error ? (
        <ErrorState
          error={error}
          onRetry={() => {
            projects.reload();
            scans.reload();
          }}
        />
      ) : loading ? (
        <Loading />
      ) : projects.data?.total === 0 ? (
        <EmptyState
          title="No projects yet"
          action={<LinkButton href="/projects">Add your first project</LinkButton>}
        >
          Register a directory inside your scan workspace, then run a scan to see findings here.
        </EmptyState>
      ) : (
        <div className="grid grid-cols-1 gap-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <Card aria-label="Registered projects">
              <p className="text-xs uppercase tracking-wide text-muted">Registered projects</p>
              <p className="mt-1 text-3xl font-semibold">{projects.data?.total ?? 0}</p>
            </Card>
            <Card aria-label="Scans">
              <p className="text-xs uppercase tracking-wide text-muted">Scans recorded</p>
              <p className="mt-1 text-3xl font-semibold">{scans.data?.total ?? 0}</p>
            </Card>
          </div>
          <Card aria-labelledby="recent-scans">
            <h2 id="recent-scans" className="mb-2 text-sm font-semibold">
              Recent scans
            </h2>
            {scans.data && scans.data.items.length > 0 ? (
              <ScanTable scans={scans.data.items} />
            ) : (
              <EmptyState title="No scans yet">
                Open a project and start a scan.
              </EmptyState>
            )}
          </Card>
        </div>
      )}
    </>
  );
}
