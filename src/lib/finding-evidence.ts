/**
 * Pure, client-safe helpers for the scan page's findings inbox: group findings
 * by the decision they need, and pull the AI's evidence out of a finding's
 * metadata (exploit path, confidence and its reason, reachability). Every field
 * is optional in stored data, so each helper returns only what is present and
 * never invents a claim.
 */

export interface InboxFinding {
  id: string;
  status?: string | null;
}

export interface InboxGroup<T extends InboxFinding> {
  key: "OPEN" | "IN_PROGRESS" | "ACCEPTED_RISK" | "RESOLVED";
  title: string;
  findings: T[];
}

const GROUPS: ReadonlyArray<{ key: InboxGroup<InboxFinding>["key"]; title: string }> = [
  { key: "OPEN", title: "Needs your decision" },
  { key: "IN_PROGRESS", title: "In progress" },
  { key: "ACCEPTED_RISK", title: "Accepted risk" },
  { key: "RESOLVED", title: "Resolved" },
];

/**
 * Groups findings by status in decision order, keeping the caller's sort order
 * inside each group. A missing status counts as OPEN (the database default).
 * False positives are not listed (the API hides them; the inbox shows a count).
 * Empty groups are dropped.
 */
export function groupFindingsForInbox<T extends InboxFinding>(findings: T[]): InboxGroup<T>[] {
  const byKey = new Map<string, T[]>(GROUPS.map((g) => [g.key, []]));
  for (const f of findings) {
    const status = f.status || "OPEN";
    byKey.get(status)?.push(f);
  }
  return GROUPS.map((g) => ({ ...g, findings: byKey.get(g.key) ?? [] })).filter(
    (g) => g.findings.length > 0,
  );
}

export interface EvidenceFinding {
  confidence?: number | null;
  metadata?: Record<string, unknown> | null;
}

export interface FindingEvidence {
  /** Source -> sink steps, e.g. ["POST /api/users", "id", "db.query(...)"]. */
  path: string[];
  /** The scanner's free-text description of how the attack works. */
  attackPath?: string;
  /** Why the model is (or is not) confident: shown as the AI's reasoning. */
  reasoning?: string;
  /** Short, checkable statements. `tone` drives the chip color. */
  claims: Array<{ label: string; tone: "positive" | "neutral" | "warning" }>;
}

const text = (v: unknown): string | undefined =>
  typeof v === "string" && v.trim() ? v.trim() : undefined;

/** The AI evidence a finding carries, or null when it carries none. */
export function findingEvidence(finding: EvidenceFinding): FindingEvidence | null {
  const m = finding.metadata ?? {};
  const method = text(m.method);
  const route = text(m.route);
  const parameter = text(m.parameter);
  const sink = text(m.sink);

  const path: string[] = [];
  if (route) path.push(method ? `${method.toUpperCase()} ${route}` : route);
  if (parameter) path.push(parameter);
  if (sink) path.push(sink);

  const claims: FindingEvidence["claims"] = [];
  if (typeof finding.confidence === "number" && finding.confidence > 0) {
    const pct = Math.round(Math.min(1, finding.confidence) * 100);
    claims.push({ label: `${pct}% confident`, tone: pct >= 80 ? "positive" : "neutral" });
  }
  if (m.reachable === true) claims.push({ label: "Reachable from your code", tone: "warning" });
  if (m.reachable === false) claims.push({ label: "Not reachable from your code", tone: "positive" });
  const preconditions = text(m.exploitPreconditions);
  if (preconditions) claims.push({ label: `Requires: ${preconditions}`, tone: "neutral" });

  const attackPath = text(m.attackPath);
  const reasoning = text(m.confidenceReason);

  // A single step is not a path: only show it when it connects at least two points.
  const usefulPath = path.length >= 2 ? path : [];
  if (!usefulPath.length && !attackPath && !reasoning && !claims.length) return null;
  return { path: usefulPath, attackPath, reasoning, claims };
}
