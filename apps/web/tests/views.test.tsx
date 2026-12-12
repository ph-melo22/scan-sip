import { render, screen, waitFor } from "@testing-library/react";
import axe from "axe-core";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { OverviewView } from "@/components/OverviewView";
import { ProjectDetailView } from "@/components/ProjectDetailView";
import { ProjectsView } from "@/components/ProjectsView";
import { ScanDetailView } from "@/components/ScanDetailView";
import { ApiError, api } from "@/lib/api";
import type { Finding, Scan, ScanDetail } from "@/lib/types";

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
    vi.spyOn(api, "getScanDiff").mockRejectedValue(new ApiError(404, "http_error", "none"));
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

describe("Scan detail: cancel, export and comparison", () => {
  beforeEach(() => {
    vi.spyOn(api, "getScanDiff").mockRejectedValue(new ApiError(404, "http_error", "none"));
    vi.spyOn(api, "listFindings").mockResolvedValue(page([]));
  });

  it("cancels a running scan and shows no export links yet", async () => {
    vi.spyOn(api, "getScan").mockResolvedValue(detail({ status: "running", finished_at: null }));
    const cancel = vi.spyOn(api, "cancelScan").mockResolvedValue({ ...scanBase, status: "running" });
    render(<ScanDetailView id={scanBase.id} />);
    await userEvent.click(await screen.findByRole("button", { name: "Cancel scan" }));
    expect(cancel).toHaveBeenCalledWith(scanBase.id);
    expect(screen.queryByRole("link", { name: /export/i })).not.toBeInTheDocument();
  });

  it("shows the API error when cancelling fails", async () => {
    vi.spyOn(api, "getScan").mockResolvedValue(detail({ status: "running", finished_at: null }));
    vi.spyOn(api, "cancelScan").mockRejectedValue(new ApiError(409, "http_error", "Scan is not running."));
    render(<ScanDetailView id={scanBase.id} />);
    await userEvent.click(await screen.findByRole("button", { name: "Cancel scan" }));
    expect(await screen.findByText("Scan is not running.")).toBeInTheDocument();
  });

  it("offers SARIF and JSON export for finished scans", async () => {
    vi.spyOn(api, "getScan").mockResolvedValue(detail());
    render(<ScanDetailView id={scanBase.id} />);
    const sarif = await screen.findByRole("link", { name: "Export SARIF" });
    expect(sarif).toHaveAttribute("href", expect.stringContaining(`/scans/${scanBase.id}/export?format=sarif`));
    expect(screen.getByRole("link", { name: "Export JSON" })).toHaveAttribute(
      "href",
      expect.stringContaining("format=json"),
    );
    expect(screen.queryByRole("button", { name: "Cancel scan" })).not.toBeInTheDocument();
  });

  it("shows new/fixed counts and warns when the comparison is not trustworthy", async () => {
    vi.spyOn(api, "getScan").mockResolvedValue(detail());
    vi.spyOn(api, "getScanDiff").mockResolvedValue({
      scan_id: scanBase.id,
      base_scan_id: "x",
      comparable: false,
      counts: { new: 2, fixed: 1, unchanged: 5 },
      new: [finding],
      fixed: [],
      truncated: false,
    });
    render(<ScanDetailView id={scanBase.id} />);
    const panel = await screen.findByTestId("scan-diff");
    expect(panel).toHaveTextContent("New2");
    expect(panel).toHaveTextContent("Fixed1");
    expect(screen.getByTestId("diff-not-comparable")).toHaveTextContent(/not analysed/i);
  });

  it("hides the comparison for the first scan of a project", async () => {
    vi.spyOn(api, "getScan").mockResolvedValue(detail());
    render(<ScanDetailView id={scanBase.id} />);
    await screen.findByRole("link", { name: "Export SARIF" });
    expect(screen.queryByTestId("scan-diff")).not.toBeInTheDocument();
  });
});


describe("Accessibility (axe, jsdom)", () => {
  // jsdom has no layout/colours, so contrast is checked by scripts/axe-audit.mjs in real Chrome.
  const audit = async (el: HTMLElement) =>
    (await axe.run(el, { rules: { "color-contrast": { enabled: false } } })).violations.map(
      (v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`,
    );

  beforeEach(() => {
    vi.spyOn(api, "getScanDiff").mockRejectedValue(new ApiError(404, "http_error", "none"));
  });

  it("scan detail page has no violations (findings table, filters, finding panel)", async () => {
    vi.spyOn(api, "getScan").mockResolvedValue(detail());
    vi.spyOn(api, "listFindings").mockResolvedValue(page([finding]));
    const { container } = render(<ScanDetailView id={scanBase.id} />);
    await userEvent.click(await screen.findByRole("button", { name: "eval-detected" }));
    expect(await audit(container)).toEqual([]);
  });

  it("incomplete-analysis notice and comparison panel have no violations", async () => {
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
    vi.spyOn(api, "getScanDiff").mockResolvedValue({
      scan_id: scanBase.id,
      base_scan_id: "x",
      comparable: false,
      counts: { new: 1, fixed: 1, unchanged: 2 },
      new: [finding],
      fixed: [finding],
      truncated: false,
    });
    const { container } = render(<ScanDetailView id={scanBase.id} />);
    await screen.findByTestId("scan-diff");
    expect(await audit(container)).toEqual([]);
  });
});


describe("Finding triage", () => {
  beforeEach(() => {
    vi.spyOn(api, "getScanDiff").mockRejectedValue(new ApiError(404, "http_error", "none"));
    vi.spyOn(api, "getScan").mockResolvedValue(detail());
  });

  it("marks a finding as a false positive with a note and refreshes the list", async () => {
    const list = vi.spyOn(api, "listFindings").mockResolvedValue(page([finding]));
    const set = vi.spyOn(api, "setTriage").mockResolvedValue({
      status: "false_positive",
      note: "test fixture",
      updated_at: scanBase.created_at,
    });
    render(<ScanDetailView id={scanBase.id} />);
    await userEvent.click(await screen.findByRole("button", { name: "eval-detected" }));
    expect(screen.getByText("Not triaged.")).toBeInTheDocument();

    await userEvent.type(screen.getByLabelText(/Note/), "test fixture");
    const calls = list.mock.calls.length;
    await userEvent.click(screen.getByRole("button", { name: "False positive" }));

    expect(set).toHaveBeenCalledWith(scanBase.id, finding.id, "false_positive", "test fixture");
    expect(await screen.findByTestId("triage-current")).toHaveTextContent(
      "False positive — test fixture",
    );
    await waitFor(() => expect(list.mock.calls.length).toBeGreaterThan(calls));
  });

  it("clears an existing decision", async () => {
    const triaged = {
      ...finding,
      triage: { status: "accepted_risk" as const, note: "later", updated_at: scanBase.created_at },
    };
    vi.spyOn(api, "listFindings").mockResolvedValue(page([triaged]));
    const clear = vi.spyOn(api, "clearTriage").mockResolvedValue(undefined);
    render(<ScanDetailView id={scanBase.id} />);
    await userEvent.click(await screen.findByRole("button", { name: "eval-detected" }));
    expect(screen.getByTestId("triage-current")).toHaveTextContent("Risk accepted — later");
    await userEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(clear).toHaveBeenCalledWith(scanBase.id, finding.id);
    expect(await screen.findByText("Not triaged.")).toBeInTheDocument();
  });

  it("shows the API error when saving fails", async () => {
    vi.spyOn(api, "listFindings").mockResolvedValue(page([finding]));
    vi.spyOn(api, "setTriage").mockRejectedValue(new ApiError(404, "http_error", "Finding not found."));
    render(<ScanDetailView id={scanBase.id} />);
    await userEvent.click(await screen.findByRole("button", { name: "eval-detected" }));
    await userEvent.click(screen.getByRole("button", { name: "Accept risk" }));
    expect(await screen.findByText("Finding not found.")).toBeInTheDocument();
  });

  it("filters by triage state", async () => {
    const list = vi.spyOn(api, "listFindings").mockResolvedValue(page([finding]));
    render(<ScanDetailView id={scanBase.id} />);
    await screen.findByRole("button", { name: "eval-detected" });
    await userEvent.selectOptions(screen.getByLabelText("Triage"), "open");
    await waitFor(() =>
      expect(list).toHaveBeenLastCalledWith(scanBase.id, expect.objectContaining({ triage: "open" })),
    );
  });
});
