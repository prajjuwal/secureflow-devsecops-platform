import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ApiClientError, type DashboardSnapshot } from "./api";
import { App } from "./App";

const snapshot: DashboardSnapshot = {
  session: {
    subject: "developer@example.test",
    tenantId: "11111111-1111-1111-1111-111111111111",
    roles: ["developer"],
    permissions: ["view_finding"],
    authenticationMethod: "oidc"
  },
  overview: {
    totalOpenFindings: 12,
    criticalHighFindings: 2,
    exploitableFindings: 0,
    internetExposedFindings: 1,
    confirmedAttackPathFindings: 0,
    findingsBreachingSla: 0,
    riskBySourceTool: { mock: 12 }
  },
  findings: [
    {
      id: "finding-1",
      title: "Synthetic dependency finding",
      sourceTool: "mock",
      severity: "high",
      status: "new",
      riskScore: 80,
      riskPriority: "high"
    }
  ],
  findingsTotal: 12,
  findingsOffset: 0,
  findingsLimit: 10
};

describe("App", () => {
  it("loads only through the supplied dashboard loader after an explicit refresh", async () => {
    const loader = vi.fn(async () => snapshot);
    render(<App loadDashboard={loader} />);

    expect(screen.getByText("No findings are loaded yet.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Refresh authorized data" }));

    await waitFor(() => expect(screen.getByText("Synthetic dependency finding")).toBeInTheDocument());
    expect(loader).toHaveBeenCalledTimes(1);
    expect(loader).toHaveBeenCalledWith({
      limit: 10,
      offset: 0,
      severity: undefined,
      status: undefined,
      sourceTool: undefined
    });
    expect(screen.getByText("Tenant 11111111-1111-1111-1111-111111111111")).toBeInTheDocument();
  });

  it("requests server-filtered queue pages instead of filtering only a local page", async () => {
    const loader = vi.fn(async () => snapshot);
    render(<App loadDashboard={loader} />);
    fireEvent.click(screen.getByRole("button", { name: "Refresh authorized data" }));
    await waitFor(() => expect(loader).toHaveBeenCalledTimes(1));

    fireEvent.change(screen.getByLabelText("Severity"), { target: { value: "high" } });
    await waitFor(() => expect(loader).toHaveBeenCalledTimes(2));
    expect(loader).toHaveLastCalledWith({
      limit: 10,
      offset: 0,
      severity: "high",
      status: undefined,
      sourceTool: undefined
    });
    expect(screen.getByText("1–1 of 12")).toBeInTheDocument();
  });

  it("shows evidence-backed analysis only after explicitly inspecting an authorized finding", async () => {
    const detail = {
      ...snapshot.findings[0],
      description: "Synthetic finding detail",
      correlationGroupId: "22222222-2222-2222-2222-222222222222",
      riskDetails: {},
      facts: {
        exploitability_assessment: { state: "likely", confidence: 0.8, missing_evidence: ["runtime trace"] },
        attack_vectors: [{ vector_category: "network", technique_description: "Public API route", confidence: 0.7, evidence: [{}] }],
        exploitability_path: [{ path_kind: "probable", summary: "Public API to dependency", nodes: [{}], edges: [{}] }],
        correlation_reasons: ["same CVE and package"],
        remediation: { recommended_fix: "Upgrade the tested dependency." }
      }
    };
    render(<App loadDashboard={async () => snapshot} loadFindingDetail={async () => detail} />);
    fireEvent.click(screen.getByRole("button", { name: "Refresh authorized data" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Inspect" })).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: "Inspect" }));

    await waitFor(() => expect(screen.getByText("Entry and impact context")).toBeInTheDocument());
    expect(screen.getByText("Public API route")).toBeInTheDocument();
    expect(screen.getByText("Public API to dependency")).toBeInTheDocument();
    expect(screen.getByText("Upgrade the tested dependency.")).toBeInTheDocument();
  });

  it("keeps server failures generic", async () => {
    render(<App loadDashboard={async () => Promise.reject(new ApiClientError("server"))} />);
    fireEvent.click(screen.getByRole("button", { name: "Refresh authorized data" }));

    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("No server response details are displayed here."));
  });
});
