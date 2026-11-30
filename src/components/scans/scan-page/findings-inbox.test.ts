import { createElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

// The full report panel is covered elsewhere; here it only needs to show which
// finding is selected and that the evidence summary is passed to it.
vi.mock("@/components/scans/finding-detail-panel", () => ({
  FindingDetailInline: (p: { finding: { title: string }; summary?: ReactNode }) =>
    createElement("div", { "data-detail": p.finding.title }, p.summary),
}));

import { FindingsInbox } from "./findings-inbox";
import { FindingEvidenceSummary } from "./finding-evidence-summary";
import type { Finding } from "./types";

const source = {
  scanId: "s1",
  sourceType: "GIT",
  repoUrl: null,
  scanSourceRef: null,
  defaultBranch: "main",
  branch: null,
  commitSha: null,
};

const f = (over: Partial<Finding>): Finding => ({
  id: "x",
  scanner: "SAST_LLM",
  severity: "HIGH",
  title: "Finding",
  description: "",
  ...over,
});

const render = (findings: Finding[], falsePositiveCount = 0) =>
  renderToStaticMarkup(
    createElement(FindingsInbox, { findings, falsePositiveCount, sourceContext: source, onStatusChange: () => {} }),
  );

describe("FindingsInbox", () => {
  const findings = [
    f({ id: "a", title: "Resolved one", status: "RESOLVED" }),
    f({ id: "b", title: "SQL injection in users route", status: "OPEN", confidence: 0.92, filePath: "src/api/users.ts", startLine: 42, isNew: true }),
    f({ id: "c", title: "Open redirect", status: "OPEN" }),
    f({ id: "d", title: "Being fixed", status: "IN_PROGRESS" }),
  ];

  it("lists groups in decision order with counts", () => {
    const html = render(findings);
    const order = ["Needs your decision · 2", "In progress · 1", "Resolved · 1"].map((t) => html.indexOf(t));
    expect(order.every((i) => i >= 0)).toBe(true);
    expect([...order].sort((x, y) => x - y)).toEqual(order);
  });

  it("selects the first finding that needs a decision and shows its detail", () => {
    const html = render(findings);
    expect(html).toContain('data-detail="SQL injection in users route"');
    expect(html.match(/aria-current="true"/g)).toHaveLength(1);
    expect(html).toMatch(/aria-current="true"[^>]*>[\s\S]*?SQL injection in users route/);
  });

  it("shows confidence, the new marker and the location on a row", () => {
    const html = render(findings);
    expect(html).toContain("92%");
    expect(html).toContain(">New<");
    expect(html).toContain("src/api/users.ts:42");
  });

  it("states how many false positives are hidden and points to the table for bulk changes", () => {
    const html = render(findings, 3);
    expect(html).toContain("3 ruled out as false positives (hidden)");
    expect(html).toContain("Switch to Table to change several findings at once.");
  });

  it("shows an empty state, mentioning hidden false positives", () => {
    expect(render([], 1)).toContain("No findings match these filters.");
    expect(render([], 1)).toContain("1 ruled out as false positives is hidden.");
    expect(render([], 0)).not.toContain("ruled out");
  });
});

describe("FindingEvidenceSummary", () => {
  it("renders nothing when the finding carries no evidence", () => {
    expect(renderToStaticMarkup(createElement(FindingEvidenceSummary, { finding: {} }))).toBe("");
  });

  it("renders the reasoning, exploit path and claims it has", () => {
    const html = renderToStaticMarkup(
      createElement(FindingEvidenceSummary, {
        finding: {
          confidence: 0.92,
          metadata: {
            method: "get",
            route: "/api/users",
            parameter: "id",
            sink: "db.query(sql + id)",
            confidenceReason: "User input reaches the query unsanitized.",
            reachable: true,
          },
        },
      }),
    );
    expect(html).toContain("Why the AI flagged this");
    expect(html).toContain("User input reaches the query unsanitized.");
    expect(html).toContain("Exploit path");
    for (const step of ["GET /api/users", "id", "db.query(sql + id)"]) expect(html).toContain(step);
    expect(html).toContain("92% confident");
    expect(html).toContain("Reachable from your code");
  });
});
