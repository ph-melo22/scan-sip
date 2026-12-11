import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api } from "@/lib/api";

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

afterEach(() => vi.unstubAllGlobals());

describe("api client", () => {
  it("parses the consistent error shape", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        json(
          {
            error: {
              code: "validation_error",
              message: "Invalid request.",
              details: [{ field: "name", message: "required" }],
            },
          },
          422,
        ),
      ),
    );
    const err = await api.createProject("", "x").catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 422, code: "validation_error", message: "Invalid request." });
    expect(err.details[0].field).toBe("name");
  });

  it("maps network failures to a friendly error", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("fetch failed")));
    const err = await api.listProjects().catch((e) => e);
    expect(err).toMatchObject({ status: 0, code: "network_error" });
  });

  it("falls back for non-JSON error bodies", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("boom", { status: 502 })));
    const err = await api.listProjects().catch((e) => e);
    expect(err).toMatchObject({ status: 502, message: "Request failed (502)." });
  });

  it("handles 204 and builds filter query strings without empty params", async () => {
    const f = vi.fn().mockResolvedValueOnce(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", f);
    await expect(api.deleteProject("abc")).resolves.toBeUndefined();
    expect(f.mock.calls[0][1]).toMatchObject({ method: "DELETE" });

    f.mockResolvedValueOnce(json({ items: [], total: 0, limit: 50, offset: 0 }));
    await api.listFindings("s1", { severity: "high", tool: "", limit: 10, offset: 20 });
    const url = String(f.mock.calls[1][0]);
    expect(url).toContain("/api/v1/scans/s1/findings?");
    expect(url).toContain("severity=high");
    expect(url).toContain("limit=10");
    expect(url).toContain("offset=20");
    expect(url).not.toContain("tool=");
  });

  it("builds scan-comparison query strings without empty params", async () => {
    const f = vi.fn().mockResolvedValue(
      json({
        baseline_scan_id: "b1",
        current_scan_id: "c1",
        project_id: "p1",
        summary: {
          new: 0,
          fixed: 0,
          unchanged: 0,
          moved: 0,
          engines_compared: [],
          baseline_incomplete_engines: [],
          current_incomplete_engines: [],
          excluded_baseline_findings: 0,
          excluded_current_findings: 0,
          comparison_complete: true,
        },
        items: [],
        total: 0,
        limit: 50,
        offset: 0,
      }),
    );
    vi.stubGlobal("fetch", f);
    await api.compareScans("c1", { baselineId: "b1", change: "new", tool: "", limit: 10 });
    const url = String(f.mock.calls[0][0]);
    expect(url).toContain("/api/v1/scans/c1/compare?");
    expect(url).toContain("baseline_id=b1");
    expect(url).toContain("change=new");
    expect(url).toContain("limit=10");
    expect(url).not.toContain("tool=");
    expect(url).not.toContain("severity=");
  });
});
