import Link from "next/link";

/**
 * Public landing page (design A, "Shows its work"). A server component with no
 * client JavaScript. Every claim here describes a shipped feature; keep it that
 * way when editing copy.
 */

const NAV = [
  { href: "#scanners", label: "Scanners" },
  { href: "#ai", label: "AI triage" },
  { href: "#fix", label: "Fixes" },
  { href: "#compliance", label: "Compliance" },
  { href: "#deploy", label: "Deploy" },
];

const GLANCE = [
  { title: "Every layer", body: "Code, dependencies, secrets, IaC, containers, Kubernetes, binaries" },
  { title: "Verified, not just flagged", body: "AI rules out false positives and says why" },
  { title: "Fix, not just report", body: "Diffs, fix PRs, verification, tickets" },
  { title: "Audit-ready", body: "Compliance mapping, SBOM, VEX, signatures" },
];

const SCANNERS = [
  { tag: "SAST · AI", title: "AI code review", body: "Reads whole files and traces data flow. Each finding carries its route, parameter, sink, attack path and confidence." },
  { tag: "SAST · rules", title: "Pattern rules", body: "Deterministic rules for fast, repeatable signals on every commit, with AI upgrades when a deeper finding supersedes them." },
  { tag: "SCA", title: "Dependencies", body: "Known CVEs with fixed versions, licenses and reachability, from online advisories or an offline mirror." },
  { tag: "Supply chain", title: "Malicious packages", body: "Flags known-malicious and suspicious packages before they ship, with removal steps." },
  { tag: "Secrets", title: "Secrets", body: "Pattern and AI detection of keys, tokens and private keys. Values are masked in evidence and redacted before any model sees them." },
  { tag: "IaC", title: "Infrastructure as code", body: "Misconfigurations in infrastructure definitions: exposed assets, weak defaults, missing encryption." },
  { tag: "Containers", title: "Container images", body: "Pull images from your registry and scan their packages and configuration." },
  { tag: "K8s", title: "Kubernetes", body: "Manifests checked against the CIS Kubernetes Benchmark and common privilege mistakes." },
  { tag: "Zero-day", title: "Zero-day hunting", body: "AI looks for novel bug classes no rule describes yet, with the same evidence and report as AI review." },
  { tag: "Binaries · mobile", title: "Compiled and mobile apps", body: "Upload .apk, .aab, .ipa, .jar, .war, .ear, .dex, .dll or .exe. Pepper decompiles it, or an agent deep-scans it in an isolated sandbox." },
];

const TRIAGE = [
  { title: "False-positive verification", body: "A true/false verdict with confidence and reasons. Ruled-out findings are hidden but kept for audit." },
  { title: "Exploit path", body: "Route, parameter and sink, plus preconditions and reachability, on every AI finding." },
  { title: "Findings inbox", body: "Grouped by the decision they need: needs a decision, in progress, accepted risk, resolved." },
  { title: "Reasoning you can read", body: "Watch the model think while it scans; download the full trace afterwards." },
  { title: "Triage chat", body: "Ask about a scan in plain language: what to fix first, what is exploitable, why." },
  { title: "Model on record", body: "Every scan records which model each scanner used, so results stay explainable later." },
];

const FIX_STEPS = [
  { title: "Suggest a fix", body: "A minimal unified diff built from the evidence, or an honest “no safe patch”." },
  { title: "Open a pull request", body: "One click opens the fix PR on GitHub against the scanned branch." },
  { title: "Verify the fix", body: "Remediation runs re-check the change, and the next scan auto-resolves what is gone." },
  { title: "Track the rest", body: "Raise tickets in Jira or Azure Boards, one at a time or in bulk." },
];

const SOURCES = [
  "Git clone",
  "PR diff scans",
  "GitHub webhooks",
  "Bitbucket webhooks",
  "Azure DevOps webhooks",
  "SVN",
  "Archive upload",
  "Container images",
  "Pre-commit hook",
  "VS Code extension",
  "Language server (LSP)",
  "MCP server for AI agents",
  "REST API keys",
];

const FRAMEWORKS = [
  "OWASP Top 10",
  "OWASP ASVS",
  "OWASP API Top 10",
  "PCI DSS",
  "SOC 2",
  "ISO 27001",
  "HIPAA",
  "NIST SSDF",
  "CWE Top 25",
  "CIS Docker",
  "CIS Kubernetes",
  "DISA STIG",
];

const REPORTS = [
  "Developer report: repro steps, impact and fixes (PDF, HTML, CSV)",
  "Executive report: risk posture and a remediation roadmap",
  "Custom reports: AI fills your organization’s own templates",
  "PDF export by section, or the whole scan",
];

const SUPPLY_CHAIN = [
  "SBOM in CycloneDX and SPDX",
  "VEX in OpenVEX and CycloneDX, with the reason each CVE does not apply",
  "Signed artifacts, keyless or with your organization’s key, verifiable in one click",
];

const GOVERN = [
  { title: "Build gates", body: "Pass or fail a build on severity, count or new findings." },
  { title: "AI policies", body: "Write rules in plain language, such as “PII must be encrypted before storage”, and the AI checks every change against them." },
  { title: "Suppressions", body: "Accept a risk once, with a note, and it stays accepted." },
  { title: "Roles and audit log", body: "Admin, Security, Developer and Viewer roles; every action logged." },
  { title: "Trends and compare", body: "See risk over time and diff any two scans file by file." },
  { title: "Alerts", body: "Slack, SIEM and outbound webhooks, plus in-app notifications." },
];

const MODELS = [
  "OpenAI",
  "Anthropic",
  "OpenRouter",
  "Azure OpenAI",
  "Azure AI Foundry",
  "Ollama (local)",
  "vLLM (self-hosted)",
  "Any compatible endpoint",
];

const DOCS_HREF = "/docs/index.html";

const primaryButton =
  "inline-flex min-h-11 items-center rounded-lg bg-primary px-5 text-[15px] font-medium text-primary-foreground transition-colors hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";
const secondaryButton =
  "inline-flex min-h-11 items-center rounded-lg border border-chatcn-border-strong px-5 text-[15px] font-medium text-foreground transition-colors hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";
const sectionLabel = "m-0 text-[13px] font-medium text-muted-foreground";
const sectionTitle = "mt-2 max-w-3xl text-[32px] font-semibold leading-[1.1] tracking-tight text-foreground sm:text-[40px]";

function PrimaryCta({ registrationOpen }: { registrationOpen: boolean }) {
  return registrationOpen ? (
    <Link href="/register" className={primaryButton}>
      Get started
    </Link>
  ) : (
    <Link href="/login" className={primaryButton}>
      Sign in
    </Link>
  );
}

function Logo() {
  return (
    <svg width="28" height="28" viewBox="0 0 28 28" aria-hidden="true" className="shrink-0">
      <rect width="28" height="28" rx="7" className="fill-foreground" />
      <path
        d="M9 19V9h5.5a3.5 3.5 0 0 1 0 7H9"
        fill="none"
        className="stroke-background"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

/** Static preview of the findings inbox, drawn in markup (not a screenshot). */
function ProductPreview() {
  return (
    <div
      role="img"
      aria-label="Preview of the Pepper findings inbox: a SQL injection finding with its exploit path, a fix diff and an Open fix PR button"
      className="min-w-0 flex-[1_1_520px] overflow-hidden rounded-[14px] border border-border bg-chatcn-bg-subtle shadow-chatcn-lg"
    >
      <div aria-hidden="true">
        <div className="flex items-center gap-2 border-b border-border bg-card px-4 py-3 text-[13px]">
          <strong className="font-semibold">mediamonitoring</strong>
          <span className="text-muted-foreground">main · 1,284 files</span>
          <span className="ml-auto inline-flex items-center gap-1.5 text-muted-foreground">
            <span className="h-1.5 w-1.5 rounded-full bg-chatcn-green" />
            Agent reviewing
          </span>
        </div>
        <div className="flex flex-wrap">
          <div className="flex flex-[1_1_190px] flex-col gap-1 border-r border-border bg-card p-3 text-xs">
            <span className="px-2 py-1 text-muted-foreground">Needs your decision · 3</span>
            <div className="rounded-lg bg-muted p-2">
              <div className="flex items-center gap-1.5 text-muted-foreground">
                <span className="h-1.5 w-1.5 rounded-full bg-orange-500" /> High · 92%
              </div>
              <div className="text-[13px] font-medium">SQL injection in users route</div>
            </div>
            <div className="p-2">
              <div className="text-muted-foreground">Medium · 78%</div>
              <div className="text-[13px]">Open redirect after login</div>
            </div>
            <div className="p-2">
              <div className="text-muted-foreground">High · 88%</div>
              <div className="text-[13px]">Exported deep-link activity</div>
            </div>
            <span className="px-2 pb-1 pt-2 text-muted-foreground">Ruled out · 41 hidden</span>
          </div>
          <div className="flex flex-[2_1_280px] flex-col gap-3 p-4 text-[13px]">
            <div className="flex items-baseline justify-between gap-2">
              <strong className="text-[15px] font-semibold">SQL injection in users route</strong>
              <span className="rounded-full border border-chatcn-red-border bg-chatcn-red-bg px-2 py-0.5 text-[11px] text-chatcn-red">
                High
              </span>
            </div>
            <div className="text-xs text-muted-foreground">
              CWE-89 · src/api/users/route.ts:42 · claude-sonnet-4-6
            </div>
            <div className="border-l border-chatcn-border-strong pl-3 leading-normal text-muted-foreground">
              Why the AI flagged this: the <code className="font-mono text-xs">id</code> query parameter reaches the
              query string with no sanitizer on the path.
            </div>
            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
              <code className="rounded-md border border-border bg-card px-1.5 py-0.5">GET /api/users</code>
              <span>→</span>
              <code className="rounded-md border border-border bg-card px-1.5 py-0.5">id</code>
              <span>→</span>
              <code className="rounded-md border border-chatcn-red-border bg-chatcn-red-bg px-1.5 py-0.5 text-chatcn-red">
                db.query(sql + id)
              </code>
            </div>
            <div className="overflow-x-auto rounded-lg border border-border bg-card p-2.5 font-mono text-[11px] leading-relaxed">
              <div className="whitespace-nowrap text-chatcn-red">- db.query(&quot;SELECT * FROM users WHERE id = &quot; + id)</div>
              <div className="whitespace-nowrap text-chatcn-green">
                + db.query(&quot;SELECT * FROM users WHERE id = $1&quot;, [id])
              </div>
            </div>
            <div className="flex flex-wrap gap-1.5 text-[11px]">
              <span className="rounded-full border border-chatcn-green-border bg-chatcn-green-bg px-2 py-0.5 text-chatcn-green">
                92% confident
              </span>
              <span className="rounded-full border border-chatcn-amber-border bg-chatcn-amber-bg px-2 py-0.5 text-chatcn-amber">
                Reachable from your code
              </span>
            </div>
            <div className="flex gap-2">
              <span className="rounded-lg bg-primary px-3 py-2 font-medium text-primary-foreground">Open fix PR</span>
              <span className="rounded-lg border border-chatcn-border-strong px-3 py-2">Not a risk</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export function LandingPage({ registrationOpen }: { registrationOpen: boolean }) {
  return (
    <div className="min-h-screen bg-background font-sans text-foreground">
      <header className="border-b border-border">
        <nav aria-label="Main" className="mx-auto flex max-w-6xl flex-wrap items-center gap-6 px-6 py-4 sm:px-8">
          <Link href="/" className="flex items-center gap-2.5 text-[17px] font-semibold text-foreground">
            <Logo />
            Pepper
          </Link>
          <div className="flex flex-1 flex-wrap gap-5 text-sm">
            {NAV.map((item) => (
              <a key={item.href} href={item.href} className="text-muted-foreground hover:text-foreground">
                {item.label}
              </a>
            ))}
          </div>
          <a href={DOCS_HREF} className="text-sm text-muted-foreground hover:text-foreground">
            Docs
          </a>
          {registrationOpen && (
            <Link href="/login" className="text-sm text-muted-foreground hover:text-foreground">
              Sign in
            </Link>
          )}
          <PrimaryCta registrationOpen={registrationOpen} />
        </nav>
      </header>

      <main>
        <section className="mx-auto flex max-w-6xl flex-wrap items-center gap-14 px-6 pb-16 pt-16 sm:px-8 sm:pt-20">
          <div className="min-w-0 flex-[1_1_440px]">
            <p className="mb-4 inline-flex items-center gap-2 rounded-full border border-border px-3 py-1.5 text-[13px] text-muted-foreground">
              <span className="h-1.5 w-1.5 rounded-full bg-chatcn-green" aria-hidden="true" />
              Runs on your infrastructure, with your models
            </p>
            <h1 className="m-0 text-[40px] font-semibold leading-[1.05] tracking-[-0.03em] sm:text-[56px]">
              AI-native code security that shows its work.
            </h1>
            <p className="mt-5 max-w-[520px] text-lg leading-relaxed text-muted-foreground sm:text-[19px]">
              Pepper scans your code, dependencies, secrets, infrastructure and compiled apps, verifies every finding
              with AI, and opens the fix. Each verdict comes with the reasoning, the exploit path and the model that
              made it.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <PrimaryCta registrationOpen={registrationOpen} />
              <a href={DOCS_HREF} className={secondaryButton}>
                Read the docs
              </a>
            </div>
            <p className="mt-7 text-[13px] text-muted-foreground">
              10 scan engines · 8 AI providers or your own endpoint · SBOM, VEX and signed reports
            </p>
          </div>
          <ProductPreview />
        </section>

        <section aria-label="At a glance" className="border-y border-border bg-chatcn-bg-subtle">
          <div className="mx-auto grid max-w-6xl grid-cols-[repeat(auto-fit,minmax(200px,1fr))] gap-6 px-6 py-7 text-sm sm:px-8">
            {GLANCE.map((g) => (
              <div key={g.title}>
                <div className="font-semibold">{g.title}</div>
                <div className="mt-1 text-muted-foreground">{g.body}</div>
              </div>
            ))}
          </div>
        </section>

        <section id="scanners" className="mx-auto max-w-6xl scroll-mt-6 px-6 pb-8 pt-24 sm:px-8">
          <p className={sectionLabel}>Scanners</p>
          <h2 className={sectionTitle}>Ten engines, one queue of findings.</h2>
          <p className="mt-4 max-w-2xl text-[17px] leading-relaxed text-muted-foreground">
            Combine any of them in one scan. Pattern rules are fast and deterministic; AI review reads code the way a
            reviewer does and traces input from the route to the sink. A shared deduplicator keeps one finding per
            root cause.
          </p>
          <div className="mt-10 grid grid-cols-[repeat(auto-fill,minmax(260px,1fr))] gap-4">
            {SCANNERS.map((s) => (
              <article key={s.title} className="rounded-xl border border-border bg-card p-5">
                <code className="font-mono text-xs text-muted-foreground">{s.tag}</code>
                <h3 className="mb-1.5 mt-2 text-[17px] font-semibold">{s.title}</h3>
                <p className="m-0 text-sm leading-relaxed text-muted-foreground">{s.body}</p>
              </article>
            ))}
          </div>
        </section>

        <section id="ai" className="mx-auto flex max-w-6xl scroll-mt-6 flex-wrap gap-14 px-6 pb-8 pt-24 sm:px-8">
          <div className="min-w-0 flex-[1_1_360px]">
            <p className={sectionLabel}>AI triage</p>
            <h2 className={sectionTitle}>Fewer findings. Each one argued.</h2>
            <p className="mt-4 text-[17px] leading-relaxed text-muted-foreground">
              Pepper treats a finding as a claim to prove. The AI checks whether it is exploitable, rules out test code
              and dead paths, and keeps the reasoning so your team can check it.
            </p>
          </div>
          <ul className="m-0 grid min-w-0 flex-[1_1_520px] list-none grid-cols-[repeat(auto-fit,minmax(240px,1fr))] gap-x-8 gap-y-6 p-0">
            {TRIAGE.map((t) => (
              <li key={t.title}>
                <h3 className="mb-1.5 mt-0 text-base font-semibold">{t.title}</h3>
                <p className="m-0 text-sm leading-relaxed text-muted-foreground">{t.body}</p>
              </li>
            ))}
          </ul>
        </section>

        <section id="fix" className="mx-auto max-w-6xl scroll-mt-6 px-6 pb-8 pt-24 sm:px-8">
          <p className={sectionLabel}>From finding to fix</p>
          <h2 className={sectionTitle}>The fix is part of the finding.</h2>
          <ol className="m-0 mt-10 grid list-none grid-cols-[repeat(auto-fit,minmax(220px,1fr))] gap-4 p-0">
            {FIX_STEPS.map((step, i) => (
              <li key={step.title} className="rounded-xl bg-chatcn-bg-subtle p-5">
                <code className="font-mono text-xs text-muted-foreground">{String(i + 1).padStart(2, "0")}</code>
                <h3 className="mb-1.5 mt-2 text-base font-semibold">{step.title}</h3>
                <p className="m-0 text-sm leading-relaxed text-muted-foreground">{step.body}</p>
              </li>
            ))}
          </ol>
        </section>

        <section id="sources" className="mx-auto flex max-w-6xl scroll-mt-6 flex-wrap gap-14 px-6 pb-8 pt-24 sm:px-8">
          <div className="min-w-0 flex-[1_1_360px]">
            <p className={sectionLabel}>Where it runs</p>
            <h2 className={sectionTitle}>In every place code changes.</h2>
            <p className="mt-4 text-[17px] leading-relaxed text-muted-foreground">
              Scan a whole repository, only a pull request&apos;s diff, or a file before it is committed.
            </p>
          </div>
          <ul className="m-0 flex min-w-0 flex-[1_1_520px] list-none flex-wrap content-start gap-2.5 p-0">
            {SOURCES.map((s) => (
              <li key={s} className="rounded-full border border-border px-3.5 py-2 text-sm">
                {s}
              </li>
            ))}
          </ul>
        </section>

        <section id="compliance" className="mx-auto max-w-6xl scroll-mt-6 px-6 pb-8 pt-24 sm:px-8">
          <p className={sectionLabel}>Compliance and reports</p>
          <h2 className={sectionTitle}>One scan, a report for every reader.</h2>
          <div className="mt-10 grid grid-cols-[repeat(auto-fit,minmax(300px,1fr))] gap-4">
            <article className="rounded-xl border border-border bg-card p-6">
              <h3 className="mb-2 mt-0 text-[17px] font-semibold">Mapped to your frameworks</h3>
              <p className="mb-4 mt-0 text-sm leading-relaxed text-muted-foreground">
                Findings mapped to controls, exported as PDF or HTML for auditors.
              </p>
              <ul className="m-0 flex list-none flex-wrap gap-1.5 p-0 text-xs">
                {FRAMEWORKS.map((f) => (
                  <li key={f} className="rounded-md bg-muted px-2 py-1">
                    {f}
                  </li>
                ))}
              </ul>
            </article>
            <article className="rounded-xl border border-border bg-card p-6">
              <h3 className="mb-2 mt-0 text-[17px] font-semibold">Reports for each audience</h3>
              <ul className="m-0 list-disc pl-[18px] text-sm leading-7 text-muted-foreground">
                {REPORTS.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
            </article>
            <article className="rounded-xl border border-border bg-card p-6">
              <h3 className="mb-2 mt-0 text-[17px] font-semibold">Supply-chain evidence</h3>
              <ul className="m-0 list-disc pl-[18px] text-sm leading-7 text-muted-foreground">
                {SUPPLY_CHAIN.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
            </article>
          </div>
        </section>

        <section id="govern" className="mx-auto max-w-6xl scroll-mt-6 px-6 pb-8 pt-24 sm:px-8">
          <p className={sectionLabel}>Govern</p>
          <h2 className={sectionTitle}>Rules your team sets, enforced on every scan.</h2>
          <div className="mt-10 grid grid-cols-[repeat(auto-fill,minmax(260px,1fr))] gap-x-8 gap-y-6">
            {GOVERN.map((g) => (
              <div key={g.title}>
                <h3 className="mb-1.5 mt-0 text-base font-semibold">{g.title}</h3>
                <p className="m-0 text-sm leading-relaxed text-muted-foreground">{g.body}</p>
              </div>
            ))}
          </div>
        </section>

        <section id="deploy" className="mx-auto max-w-6xl scroll-mt-6 px-6 pb-8 pt-24 sm:px-8">
          {/* Deliberately always dark in both themes: the page's one contrast band. */}
          <div className="flex flex-wrap gap-12 rounded-[20px] bg-neutral-950 px-8 py-14 text-neutral-50 sm:px-12">
            <div className="min-w-0 flex-[1_1_380px]">
              <p className="m-0 text-[13px] font-medium text-neutral-400">Your models, your infrastructure</p>
              <h2 className="mt-2 text-[32px] font-semibold leading-[1.1] tracking-tight text-neutral-50 sm:text-[40px]">
                Bring your own model, or keep it all on-prem.
              </h2>
              <p className="mt-4 text-[17px] leading-relaxed text-neutral-300">
                Point Pepper at a hosted provider or a model you run yourself. Secrets and sensitive values are redacted
                before anything reaches a model.
              </p>
            </div>
            <ul className="m-0 grid min-w-0 flex-[1_1_420px] list-none grid-cols-[repeat(auto-fit,minmax(160px,1fr))] content-center gap-2.5 p-0">
              {MODELS.map((m) => (
                <li key={m} className="rounded-[10px] border border-neutral-800 p-3.5 text-sm">
                  {m}
                </li>
              ))}
            </ul>
          </div>
        </section>

        <section id="start" className="mx-auto max-w-6xl px-6 py-28 text-center sm:px-8">
          <h2 className="mx-auto max-w-3xl text-[36px] font-semibold leading-[1.1] tracking-tight sm:text-[44px]">
            See your own code reviewed, verified and fixed.
          </h2>
          <p className="mx-auto mt-4 max-w-xl text-[17px] text-muted-foreground">
            Bring a repository and run your first scan with the model of your choice.
          </p>
          <div className="mt-8 flex flex-wrap justify-center gap-3">
            <PrimaryCta registrationOpen={registrationOpen} />
            <a href={DOCS_HREF} className={secondaryButton}>
              Read the docs
            </a>
          </div>
        </section>
      </main>

      <footer className="border-t border-border">
        <div className="mx-auto flex max-w-6xl flex-wrap justify-between gap-4 px-6 py-8 text-[13px] text-muted-foreground sm:px-8">
          <span>Pepper by Votal</span>
          <a href={DOCS_HREF} className="text-muted-foreground hover:text-foreground">
            Documentation
          </a>
        </div>
      </footer>
    </div>
  );
}
