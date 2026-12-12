import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { LandingPage } from "./landing-page";

const render = (registrationOpen: boolean) =>
  renderToStaticMarkup(createElement(LandingPage, { registrationOpen }));

describe("LandingPage", () => {
  const html = render(true);

  it("has one h1 with the headline", () => {
    expect(html.match(/<h1[\s>]/g)).toHaveLength(1);
    expect(html).toContain("AI-native code security that shows its work.");
  });

  it("describes all ten scan engines", () => {
    for (const title of [
      "AI code review",
      "Pattern rules",
      "Dependencies",
      "Malicious packages",
      "Secrets",
      "Infrastructure as code",
      "Container images",
      "Kubernetes",
      "Zero-day hunting",
      "Compiled and mobile apps",
    ]) {
      expect(html).toContain(`>${title}</h3>`);
    }
  });

  it("lists the compliance frameworks, supply-chain formats and AI providers", () => {
    for (const item of ["OWASP ASVS", "PCI DSS", "SOC 2", "ISO 27001", "HIPAA", "NIST SSDF", "DISA STIG", "CIS Kubernetes"]) {
      expect(html).toContain(item);
    }
    for (const item of ["CycloneDX", "SPDX", "OpenVEX"]) expect(html).toContain(item);
    for (const item of ["OpenAI", "Anthropic", "OpenRouter", "Azure AI Foundry", "Ollama (local)", "vLLM (self-hosted)"]) {
      expect(html).toContain(item);
    }
  });

  it("every in-page nav link has a matching section", () => {
    const targets = [...html.matchAll(/href="#([a-z-]+)"/g)].map((m) => m[1]);
    expect(targets.length).toBeGreaterThan(0);
    for (const id of new Set(targets)) expect(html).toContain(`id="${id}"`);
  });

  it("points docs links at the bundled documentation", () => {
    expect(html).toContain('href="/docs/index.html"');
  });

  it("offers Get started and Sign in when public registration is open", () => {
    expect(html).toContain('href="/register"');
    expect(html).toContain("Get started");
    expect(html).toContain('href="/login"');
  });

  it("never links to registration when it is closed; Sign in is the main action", () => {
    const closed = render(false);
    expect(closed).not.toContain('href="/register"');
    expect(closed).not.toContain("Get started");
    expect(closed).toContain('href="/login"');
    expect(closed).toContain("Sign in");
  });
});
