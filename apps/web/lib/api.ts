import type {
  ExportFormat,
  Finding,
  FindingFilters,
  Page,
  Project,
  Scan,
  ScanDetail,
  ScanDiff,
  Triage,
  TriageStatus,
} from "./types";

export const API_BASE = (process.env.NEXT_PUBLIC_SCAN_API_URL ?? "http://127.0.0.1:8000").replace(
  /\/$/,
  "",
);

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public details?: { field: string; message: string }[],
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: { Accept: "application/json", ...(init?.headers ?? {}) },
      cache: "no-store",
    });
  } catch {
    throw new ApiError(
      0,
      "network_error",
      "Cannot reach the Scan-SIP API. Check that it is running and that CORS allows this origin.",
    );
  }
  if (res.status === 204) return undefined as T;
  let body: unknown = null;
  try {
    body = await res.json();
  } catch {
    /* non-JSON body */
  }
  if (!res.ok) {
    const err = (body as { error?: { code?: string; message?: string; details?: never } } | null)
      ?.error;
    throw new ApiError(
      res.status,
      err?.code ?? "http_error",
      err?.message ?? `Request failed (${res.status}).`,
      err?.details,
    );
  }
  return body as T;
}

const qs = (params: Record<string, string | number | undefined | null>) => {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
};

export const api = {
  listProjects: (limit = 100, offset = 0) =>
    request<Page<Project>>(`/api/v1/projects${qs({ limit, offset })}`),
  getProject: (id: string) => request<Project>(`/api/v1/projects/${encodeURIComponent(id)}`),
  createProject: (name: string, path: string) =>
    request<Project>("/api/v1/projects", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, path }),
    }),
  deleteProject: (id: string) =>
    request<void>(`/api/v1/projects/${encodeURIComponent(id)}`, { method: "DELETE" }),
  startScan: (projectId: string) =>
    request<Scan>(`/api/v1/projects/${encodeURIComponent(projectId)}/scans`, { method: "POST" }),
  listScans: (opts: { projectId?: string; limit?: number; offset?: number } = {}) =>
    request<Page<Scan>>(
      `/api/v1/scans${qs({ project_id: opts.projectId, limit: opts.limit ?? 20, offset: opts.offset })}`,
    ),
  setTriage: (scanId: string, findingId: string, status: TriageStatus, note: string) =>
    request<Triage>(
      `/api/v1/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/triage`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status, note }),
      },
    ),
  clearTriage: (scanId: string, findingId: string) =>
    request<void>(
      `/api/v1/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/triage`,
      { method: "DELETE" },
    ),
  cancelScan: (id: string) =>
    request<Scan>(`/api/v1/scans/${encodeURIComponent(id)}/cancel`, { method: "POST" }),
  getScanDiff: (id: string) =>
    request<ScanDiff>(`/api/v1/scans/${encodeURIComponent(id)}/diff`),
  exportUrl: (id: string, format: ExportFormat) =>
    `${API_BASE}/api/v1/scans/${encodeURIComponent(id)}/export?format=${format}`,
  getScan: (id: string) => request<ScanDetail>(`/api/v1/scans/${encodeURIComponent(id)}`),
  listFindings: (scanId: string, f: FindingFilters = {}) =>
    request<Page<Finding>>(
      `/api/v1/scans/${encodeURIComponent(scanId)}/findings${qs({
        severity: f.severity,
        engine: f.engine,
        tool: f.tool,
        triage: f.triage,
        limit: f.limit ?? 50,
        offset: f.offset,
      })}`,
    ),
};
