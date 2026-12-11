"use client";

import Link from "next/link";
import { useState } from "react";
import { ApiError, api } from "@/lib/api";
import { useAsync } from "@/lib/hooks";
import {
  Card,
  EmptyState,
  ErrorState,
  Loading,
  PageHeader,
  buttonClass,
  formatDate,
} from "./ui";

export function ProjectsView() {
  const { data, error, loading, reload } = useAsync(() => api.listProjects(100), []);
  const [name, setName] = useState("");
  const [path, setPath] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setFormError(null);
    setSubmitting(true);
    try {
      await api.createProject(name.trim(), path.trim());
      setName("");
      setPath("");
      reload();
    } catch (err) {
      const e2 = err as ApiError;
      setFormError(
        e2.details?.length ? e2.details.map((d) => `${d.field}: ${d.message}`).join(" · ") : e2.message,
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Projects"
        subtitle="Only directories inside the configured scan workspace can be registered."
      />
      <div className="grid gap-6 lg:grid-cols-[1fr_22rem]">
        <div>
          {error ? (
            <ErrorState error={error} onRetry={reload} />
          ) : loading && !data ? (
            <Loading />
          ) : data && data.items.length > 0 ? (
            <ul className="grid gap-3">
              {data.items.map((p) => (
                <li key={p.id}>
                  <Card>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0">
                        <Link
                          href={`/projects/${p.id}`}
                          className="font-medium text-accent hover:underline"
                        >
                          {p.name}
                        </Link>
                        <p className="truncate font-mono text-xs text-muted">{p.relative_path}</p>
                      </div>
                      <span className="text-xs text-muted">Added {formatDate(p.created_at)}</span>
                    </div>
                  </Card>
                </li>
              ))}
            </ul>
          ) : (
            <EmptyState title="No projects registered">
              Use the form to register a directory that lives inside your scan workspace.
            </EmptyState>
          )}
        </div>

        <Card aria-labelledby="add-project" className="h-fit">
          <h2 id="add-project" className="mb-3 text-sm font-semibold">
            Add project
          </h2>
          <form onSubmit={onSubmit} noValidate className="grid gap-3">
            <div>
              <label htmlFor="project-name" className="mb-1 block text-xs text-muted">
                Name
              </label>
              <input
                id="project-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
                maxLength={100}
                aria-describedby={formError ? "project-form-error" : undefined}
                className="w-full rounded-md border border-border bg-bg px-2 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="project-path" className="mb-1 block text-xs text-muted">
                Path relative to the workspace
              </label>
              <input
                id="project-path"
                value={path}
                onChange={(e) => setPath(e.target.value)}
                required
                placeholder="my-app"
                spellCheck={false}
                aria-describedby="project-path-help"
                className="w-full rounded-md border border-border bg-bg px-2 py-1.5 font-mono text-sm"
              />
              <p id="project-path-help" className="mt-1 text-xs text-muted">
                e.g. <code>my-app</code> for <code>~/scan-workspace/my-app</code>. Absolute paths and{" "}
                <code>..</code> are rejected.
              </p>
            </div>
            {formError && (
              <p id="project-form-error" role="alert" className="text-sm text-danger">
                {formError}
              </p>
            )}
            <button
              type="submit"
              disabled={submitting || !name.trim() || !path.trim()}
              className={buttonClass("primary")}
            >
              {submitting ? "Adding…" : "Add project"}
            </button>
          </form>
        </Card>
      </div>
    </>
  );
}
