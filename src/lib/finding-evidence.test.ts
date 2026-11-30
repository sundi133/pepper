import { describe, expect, it } from "vitest";
import { findingEvidence, groupFindingsForInbox } from "./finding-evidence";

describe("groupFindingsForInbox", () => {
  it("groups by decision order and keeps the caller's order inside each group", () => {
    const groups = groupFindingsForInbox([
      { id: "a", status: "RESOLVED" },
      { id: "b", status: "OPEN" },
      { id: "c", status: "IN_PROGRESS" },
      { id: "d", status: "OPEN" },
      { id: "e", status: "ACCEPTED_RISK" },
    ]);
    expect(groups.map((g) => g.key)).toEqual(["OPEN", "IN_PROGRESS", "ACCEPTED_RISK", "RESOLVED"]);
    expect(groups[0].findings.map((f) => f.id)).toEqual(["b", "d"]);
  });

  it("treats a missing status as open and drops empty groups", () => {
    const groups = groupFindingsForInbox([{ id: "a" }, { id: "b", status: null }]);
    expect(groups).toHaveLength(1);
    expect(groups[0]).toMatchObject({ key: "OPEN", title: "Needs your decision" });
  });

  it("does not list false positives (the API hides them; the inbox shows a count)", () => {
    expect(groupFindingsForInbox([{ id: "a", status: "FALSE_POSITIVE" }])).toEqual([]);
  });

  it("returns no groups for no findings", () => {
    expect(groupFindingsForInbox([])).toEqual([]);
  });
});

describe("findingEvidence", () => {
  it("builds a source-to-sink path and claims from AI metadata", () => {
    const ev = findingEvidence({
      confidence: 0.92,
      metadata: {
        method: "get",
        route: "/api/users",
        parameter: "id",
        sink: "db.query(sql + id)",
        attackPath: "The id query param is concatenated into SQL.",
        confidenceReason: "User input reaches the query with no sanitizer.",
        reachable: true,
      },
    });
    expect(ev).toEqual({
      path: ["GET /api/users", "id", "db.query(sql + id)"],
      attackPath: "The id query param is concatenated into SQL.",
      reasoning: "User input reaches the query with no sanitizer.",
      claims: [
        { label: "92% confident", tone: "positive" },
        { label: "Reachable from your code", tone: "warning" },
      ],
    });
  });

  it("returns null when the finding carries no evidence", () => {
    expect(findingEvidence({})).toBeNull();
    expect(findingEvidence({ confidence: 0, metadata: { scanner: "SAST_PATTERN" } })).toBeNull();
  });

  it("does not present a single point as a path", () => {
    const ev = findingEvidence({ metadata: { sink: "eval(x)", attackPath: "Eval of input." } });
    expect(ev?.path).toEqual([]);
    expect(ev?.attackPath).toBe("Eval of input.");
  });

  it("reports unreachable dependencies and preconditions, and ignores blank or non-string values", () => {
    const ev = findingEvidence({
      confidence: 0.4,
      metadata: { reachable: false, exploitPreconditions: "Attacker controls the config file", route: "  ", sink: 42 },
    });
    expect(ev?.claims).toEqual([
      { label: "40% confident", tone: "neutral" },
      { label: "Not reachable from your code", tone: "positive" },
      { label: "Requires: Attacker controls the config file", tone: "neutral" },
    ]);
    expect(ev?.path).toEqual([]);
  });

  it("caps confidence at 100%", () => {
    expect(findingEvidence({ confidence: 1.7 })?.claims[0].label).toBe("100% confident");
  });
});
