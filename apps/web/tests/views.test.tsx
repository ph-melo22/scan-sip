import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { OverviewView } from "@/components/OverviewView";
import { ProjectDetailView } from "@/components/ProjectDetailView";
import { ProjectsView } from "@/components/ProjectsView";
import { ScanComparison } from "@/components/ScanComparison";
import { ScanDetailView } from "@/components/ScanDetailView";
import { ApiError, api } from "@/lib/api";
import type { Finding, Scan, ScanComparison as ScanComparisonData, ScanDetail } from "@/lib/types";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => "/",
}));

const page = <T,>(items: T[]) => ({ items, total: items.length, limit: 50, offset: 0 });
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

const scanBase: Scan = {
  id: "11111111-1111-1111-1111-111111111111",
  project_id: "22222222-2222-2222-2222-222222222222",
  project_name: "Demo",
  status: "completed",
  started_at: "2026-01-01T10:00:00Z",
  finished_at: "2026-01-01T10:00:02Z",
  created_at: "2026-01-01T10:00:00Z",
  summary: {
    total_findings: 1,
    severity_counts: { high: 1 },
    analysis_complete: true,
    incomplete_engines: [],
  },
  error_message: null,
};

const finding: Finding = {
  id: "f1",
  scan_id: scanBase.id,
  engine: "security",
  tool: "semgrep",
  rule_id: "python.eval",
  title: "eval-detected",
  description: "Detected eval().",
  severity: "high",
  file_path: "src/app.py",
  line_start: 3,
  line_end: 3,
  evidence: "eval(x)",
  remediation: "Do not eval.",
  fingerprint: "abc",
  metadata: {},
  created_at: scanBase.created_at,
};

const detail = (over: Partial<ScanDetail> = {}): ScanDetail => ({
  ...scanBase,
  engine_runs: [
    {
      engine: "security/semgrep",
      status: "completed",
      tool_version: "1.0",
      duration_ms: 10,
      finding_count: 1,
      message: "",
    },
  ],
  ...over,
});

beforeEach(() => vi.restoreAllMocks());
afterEach(() => vi.unstubAllGlobals());

describe("Overview", () => {
  it("shows loading, then the empty state when no projects exist", async () => {
    vi.spyOn(api, "listProjects").mockResolvedValue(page([]));
    vi.spyOn(api, "listScans").mockResolvedValue(page([]));
    render(<OverviewView />);
    expect(screen.getByRole("status")).toHaveTextContent(/loading/i);
    expect(await screen.findByText("No projects yet")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /add your first project/i })).toHaveAttribute(
      "href",
      "/projects",
    );
  });

  it("renders real scans when populated", async () => {
    vi.spyOn(api, "listProjects").mockResolvedValue({ ...page([{} as never]), total: 1 });
    vi.spyOn(api, "listScans").mockResolvedValue(page([scanBase]));
    render(<OverviewView />);
    expect(await screen.findByText("Recent scans")).toBeInTheDocument();
    expect(screen.getByText("Demo")).toBeInTheDocument();
    expect(screen.getByText("Completed")).toBeInTheDocument();
  });

  it("shows an error with retry when the API is unreachable", async () => {
    const err = new ApiError(0, "network_error", "Cannot reach the Scan-SIP API.");
    vi.spyOn(api, "listProjects").mockRejectedValue(err);
    vi.spyOn(api, "listScans").mockRejectedValue(err);
    render(<OverviewView />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Cannot reach the Scan-SIP API.");
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });
});

describe("Projects", () => {
  it("shows API validation errors from the add-project form", async () => {
    vi.spyOn(api, "listProjects").mockResolvedValue(page([]));
    vi.spyOn(api, "createProject").mockRejectedValue(
      new ApiError(422, "http_error", "Path must not contain '..'."),
    );
    render(<ProjectsView />);
    await screen.findByText("No projects registered");
    const submit = screen.getByRole("button", { name: "Add project" });
    expect(submit).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Name"), "x");
    await userEvent.type(screen.getByLabelText(/path relative/i), "../etc");
    await userEvent.click(submit);
    expect(await screen.findByRole("alert")).toHaveTextContent("Path must not contain");
  });

  it("lists projects with relative paths only", async () => {
    vi.spyOn(api, "listProjects").mockResolvedValue(
      page([
        {
          id: "p1",
          name: "Demo",
          relative_path: "demo",
          created_at: scanBase.created_at,
          updated_at: scanBase.created_at,
        },
      ]),
    );
    render(<ProjectsView />);
    expect(await screen.findByRole("link", { name: "Demo" })).toHaveAttribute("href", "/projects/p1");
    expect(screen.getByText("demo")).toBeInTheDocument();
  });
});

describe("Project detail", () => {
  const project = {
    id: scanBase.project_id,
    name: "Demo",
    relative_path: "demo",
    created_at: scanBase.created_at,
    updated_at: scanBase.created_at,
  };

  it("disables Start scan while a scan is active", async () => {
    vi.spyOn(api, "getProject").mockResolvedValue(project);
    vi.spyOn(api, "listScans").mockResolvedValue(page([{ ...scanBase, status: "running" }]));
    render(<ProjectDetailView id={project.id} />);
    const btn = await screen.findByRole("button", { name: /scan in progress/i });
    expect(btn).toBeDisabled();
  });

  it("enables Start scan when idle and warns on incomplete analysis", async () => {
    vi.spyOn(api, "getProject").mockResolvedValue(project);
    vi.spyOn(api, "listScans").mockResolvedValue(
      page([
        {
          ...scanBase,
          status: "completed_with_errors",
          summary: { analysis_complete: false, incomplete_engines: ["security/semgrep"] },
        },
      ]),
    );
    render(<ProjectDetailView id={project.id} />);
    expect(await screen.findByRole("button", { name: "Start scan" })).toBeEnabled();
    expect(screen.getByText(/not a clean result/i)).toBeInTheDocument();
  });
});

describe("Scan detail", () => {
  beforeEach(() => {
    // The comparison section lists earlier scans; default to none in these tests.
    vi.spyOn(api, "listScans").mockResolvedValue(page([]));
  });

  it("renders findings with a redacted-evidence detail panel", async () => {
    vi.spyOn(api, "getScan").mockResolvedValue(detail());
    vi.spyOn(api, "listFindings").mockResolvedValue(page([finding]));
    render(<ScanDetailView id={scanBase.id} />);
    const row = await screen.findByRole("button", { name: "eval-detected" });
    expect(screen.queryByTestId("incomplete-notice")).not.toBeInTheDocument();
    await userEvent.click(row);
    const panel = screen.getByLabelText("Finding detail");
    expect(panel).toHaveTextContent("python.eval");
    expect(panel).toHaveTextContent("src/app.py:3");
    expect(panel).toHaveTextContent("Evidence (redacted)");
    expect(panel).toHaveTextContent("Do not eval.");
  });

  it("explicitly warns when an engine is unavailable and never calls it clean", async () => {
    vi.spyOn(api, "getScan").mockResolvedValue(
      detail({
        status: "completed_with_errors",
        engine_runs: [
          {
            engine: "security/gitleaks",
            status: "unavailable",
            tool_version: null,
            duration_ms: 1,
            finding_count: 0,
            message: "gitleaks is not installed.",
          },
        ],
        summary: { total_findings: 0, severity_counts: {}, analysis_complete: false },
      }),
    );
    vi.spyOn(api, "listFindings").mockResolvedValue(page([]));
    render(<ScanDetailView id={scanBase.id} />);
    const notice = await screen.findByTestId("incomplete-notice");
    expect(notice).toHaveTextContent("security/gitleaks (unavailable)");
    expect(notice).toHaveTextContent(/not a clean result/i);
    expect(await screen.findByText("No findings match")).toBeInTheDocument();
    // the empty state must not read as "all good" either
    expect(screen.getByText(/some engines did not run/i)).toBeInTheDocument();
  });

  it("does not fetch findings while the scan is still running", async () => {
    vi.spyOn(api, "getScan").mockResolvedValue(detail({ status: "running", finished_at: null }));
    const spy = vi.spyOn(api, "listFindings").mockResolvedValue(page([]));
    render(<ScanDetailView id={scanBase.id} />);
    expect(await screen.findByText(/scan in progress/i)).toBeInTheDocument();
    expect(spy).not.toHaveBeenCalled();
  });

  it("passes filters to the API", async () => {
    vi.spyOn(api, "getScan").mockResolvedValue(detail());
    const spy = vi.spyOn(api, "listFindings").mockResolvedValue(page([finding]));
    render(<ScanDetailView id={scanBase.id} />);
    await screen.findByRole("button", { name: "eval-detected" });
    await userEvent.selectOptions(screen.getByLabelText("Severity"), "high");
    await waitFor(() =>
      expect(spy).toHaveBeenLastCalledWith(
        scanBase.id,
        expect.objectContaining({ severity: "high", offset: 0 }),
      ),
    );
  });
});

describe("Scan comparison", () => {
  const earlier: Scan = {
    ...scanBase,
    id: "33333333-3333-3333-3333-333333333333",
    created_at: "2025-12-31T10:00:00Z",
    started_at: "2025-12-31T10:00:00Z",
    summary: { total_findings: 2, severity_counts: { high: 2 }, analysis_complete: true },
  };

  const comparison = (over: Partial<ScanComparisonData> = {}): ScanComparisonData => ({
    baseline_scan_id: earlier.id,
    current_scan_id: scanBase.id,
    project_id: scanBase.project_id,
    summary: {
      new: 1,
      fixed: 1,
      unchanged: 1,
      moved: 1,
      engines_compared: ["security/semgrep"],
      baseline_incomplete_engines: [],
      current_incomplete_engines: [],
      excluded_baseline_findings: 0,
      excluded_current_findings: 0,
      comparison_complete: true,
    },
    items: [
      {
        change: "unchanged",
        moved: true,
        line_shift: 3,
        baseline_line_start: 3,
        finding: { ...finding, id: "c-moved", line_start: 6, line_end: 6 },
      },
      {
        change: "fixed",
        moved: false,
        line_shift: null,
        baseline_line_start: null,
        finding: { ...finding, id: "b-fixed", title: "old-issue", line_start: 9, line_end: 9 },
      },
      {
        change: "new",
        moved: false,
        line_shift: null,
        baseline_line_start: null,
        finding: { ...finding, id: "c-new", title: "fresh-issue", line_start: 12, line_end: 12 },
      },
    ],
    total: 3,
    limit: 50,
    offset: 0,
    ...over,
  });

  function stubScans(compareImpl?: () => Promise<ScanComparisonData>) {
    vi.spyOn(api, "listScans").mockResolvedValue(page([scanBase, earlier]));
    return vi.spyOn(api, "compareScans").mockImplementation(compareImpl ?? (async () => comparison()));
  }

  it("explains there is nothing to compare against when no earlier scan exists", async () => {
    vi.spyOn(api, "listScans").mockResolvedValue(page([scanBase]));
    render(<ScanComparison scan={detail()} />);
    expect(await screen.findByText(/no earlier finished scan/i)).toBeInTheDocument();
  });

  it("shows new/fixed/unchanged counts and moved locations after picking a baseline", async () => {
    stubScans();
    render(<ScanComparison scan={detail()} />);
    await userEvent.selectOptions(await screen.findByLabelText("Baseline scan"), earlier.id);

    expect(await screen.findByRole("button", { name: "New (1)" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Fixed (1)" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Unchanged (1)" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "All (3)" })).toBeInTheDocument();
    expect(screen.getByText(/1 unchanged finding moved line/i)).toBeInTheDocument();
    expect(screen.getByText("Unchanged (moved)")).toBeInTheDocument();
    expect(screen.getByText("src/app.py:3 → 6")).toBeInTheDocument();
    expect(screen.getByText("fresh-issue")).toBeInTheDocument();
    expect(screen.getByText("old-issue")).toBeInTheDocument();
  });

  it("passes the change filter to the API", async () => {
    const spy = stubScans();
    render(<ScanComparison scan={detail()} />);
    await userEvent.selectOptions(await screen.findByLabelText("Baseline scan"), earlier.id);
    await screen.findByRole("button", { name: "Fixed (1)" });
    await userEvent.click(screen.getByRole("button", { name: "Fixed (1)" }));
    await waitFor(() =>
      expect(spy).toHaveBeenLastCalledWith(
        scanBase.id,
        expect.objectContaining({ baselineId: earlier.id, change: "fixed", offset: 0 }),
      ),
    );
  });

  it("warns when the comparison only covers engines completed in both scans", async () => {
    stubScans(async () =>
      comparison({
        summary: {
          ...comparison().summary,
          comparison_complete: false,
          current_incomplete_engines: ["security/gitleaks"],
          excluded_current_findings: 2,
        },
      }),
    );
    render(<ScanComparison scan={detail()} />);
    await userEvent.selectOptions(await screen.findByLabelText("Baseline scan"), earlier.id);
    const notice = await screen.findByTestId("compare-incomplete-notice");
    expect(notice).toHaveTextContent(/comparison is partial/i);
    expect(notice).toHaveTextContent("security/gitleaks (this scan)");
    expect(notice).toHaveTextContent(/not counted as new or fixed/i);
  });
});
