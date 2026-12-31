/**
 * The instance's own AI keys are never used for an AWS Marketplace
 * organization (specs/001-aws-marketplace-saas, requirements 13 and 14).
 * Covers each place an instance key can be picked up.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { encryptSecret } from "@/lib/token-encryption";
import {
  analyzeWithLlm,
  createLlmClient,
  getLlmConfig,
  OWN_LLM_KEY_REQUIRED,
  streamChatWithLlm,
} from "@/lib/llm-gateway";
import { buildOrgSettingsForJob } from "@/lib/org-settings-job";
import { checkLlmAvailable } from "@/lib/llm-preflight";

const INSTANCE = "instance-key";
const saved = (key: string) => "enc:" + encryptSecret(key);

beforeEach(() => {
  vi.stubEnv("NEXTAUTH_SECRET", "test-secret");
  vi.stubEnv("LLM_API_KEY", INSTANCE);
  vi.stubEnv("OPENAI_API_KEY", "");
  vi.stubEnv("OPENROUTER_API_KEY", "");
  vi.stubEnv("LLM_PROVIDER", "openai");
});
afterEach(() => vi.unstubAllEnvs());

describe("getLlmConfig", () => {
  it("is unchanged for a direct customer with no key of their own", () => {
    expect(getLlmConfig({ llmApiKey: null }).apiKey).toBe(INSTANCE);
    expect(getLlmConfig(null).apiKey).toBe(INSTANCE);
  });

  it("gives an AWS organization with no key the placeholder, not the instance's key", () => {
    const cfg = getLlmConfig({ requireOwnLlmKey: true, llmApiKey: null });
    expect(cfg.apiKey).toBe(OWN_LLM_KEY_REQUIRED);
  });

  it("does not accept the instance's key saved as the organization's", () => {
    const cfg = getLlmConfig({ requireOwnLlmKey: true, llmApiKey: saved(INSTANCE) });
    expect(cfg.apiKey).toBe(OWN_LLM_KEY_REQUIRED);
  });

  it("uses an AWS organization's own key and provider", () => {
    const cfg = getLlmConfig({
      requireOwnLlmKey: true,
      llmApiKey: saved("buyers-key"),
      llmProvider: "anthropic",
      llmModel: "their-model",
    });
    expect(cfg).toMatchObject({ apiKey: "buyers-key", provider: "anthropic", model: "their-model" });
  });
});

describe("the key a scan job carries", () => {
  it("is unchanged for a direct customer", () => {
    const job = buildOrgSettingsForJob({ llmApiKey: null }, "org-1");
    expect(job.llmApiKey).toBe(INSTANCE);
    expect(job.requireOwnLlmKey).toBeUndefined();
  });

  it("is the placeholder for an AWS organization with no key", () => {
    const job = buildOrgSettingsForJob({ requireOwnLlmKey: true, llmApiKey: null }, "org-1");
    expect(job.llmApiKey).toBe(OWN_LLM_KEY_REQUIRED);
    expect(job.requireOwnLlmKey).toBe(true);
  });

  it("is the placeholder when the saved key is really the instance's", () => {
    const job = buildOrgSettingsForJob(
      { requireOwnLlmKey: true, llmApiKey: saved(INSTANCE) },
      "org-1",
    );
    expect(job.llmApiKey).toBe(OWN_LLM_KEY_REQUIRED);
  });

  it("is the AWS organization's own key when it has one", () => {
    const job = buildOrgSettingsForJob(
      { requireOwnLlmKey: true, llmApiKey: saved("buyers-key"), llmProvider: "openrouter" },
      "org-1",
    );
    expect(job).toMatchObject({ llmApiKey: "buyers-key", llmProvider: "openrouter" });
  });
});

describe("an AI client built for the placeholder", () => {
  it.each(["openai", "openrouter", "anthropic"])(
    "never carries the instance's key (%s)",
    (provider) => {
      vi.stubEnv("OPENROUTER_API_KEY", "instance-openrouter-key");
      const client = createLlmClient({
        provider,
        baseUrl: "https://api.example.com/v1",
        apiKey: OWN_LLM_KEY_REQUIRED,
        model: "m",
      });
      if (client.type === "ollama") throw new Error("unexpected ollama client");
      expect(client.client.apiKey).toBe(OWN_LLM_KEY_REQUIRED);
    },
  );
});

describe("the check before a scan's AI passes", () => {
  it("says the organization has not added its own key, without calling a provider", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const result = await checkLlmAvailable({
      provider: "openai",
      baseUrl: "https://api.openai.com/v1",
      apiKey: OWN_LLM_KEY_REQUIRED,
      model: "gpt-4o-mini",
    });
    expect(result.ok).toBe(false);
    expect(!result.ok && result.reason).toContain("has not added its own AI key");
    expect(fetchSpy).not.toHaveBeenCalled();
    fetchSpy.mockRestore();
  });
});

describe("the mobile AI paths that read an instance key directly", () => {
  beforeEach(() => {
    vi.stubEnv("OPENROUTER_API_KEY", "instance-openrouter-key");
    vi.stubEnv("E2B_API_KEY", "e2b");
    vi.stubEnv("ENABLE_AGENT_SCAN", "true");
  });

  it("agent scan: uses the instance's key for a direct customer", async () => {
    vi.resetModules();
    const { agentScanUnavailableReason } = await import("@/scanners/mobile-agent/config");
    expect(agentScanUnavailableReason({ llmProvider: "openai" })).toBeNull();
  });

  it("agent scan: is unavailable to an AWS organization without its own OpenRouter key", async () => {
    vi.resetModules();
    const { agentScanConfig } = await import("@/scanners/mobile-agent/config");
    expect(agentScanConfig({ llmProvider: "openai", requireOwnLlmKey: true })).toBeNull();
    expect(
      agentScanConfig({ llmProvider: "openrouter", llmApiKey: OWN_LLM_KEY_REQUIRED }),
    ).toBeNull();
  });

  it("agent scan: runs on an AWS organization's own OpenRouter key", async () => {
    vi.resetModules();
    const { agentScanConfig } = await import("@/scanners/mobile-agent/config");
    const cfg = agentScanConfig({
      llmProvider: "openrouter",
      llmApiKey: "buyers-openrouter-key",
      requireOwnLlmKey: true,
    });
    expect(JSON.stringify(cfg)).toContain("buyers-openrouter-key");
    expect(JSON.stringify(cfg)).not.toContain("instance-openrouter-key");
  });

  it("mobile review: is skipped for an AWS organization before any key is read", () => {
    const src = readFileSync(join(process.cwd(), "src/scanners/mobile/index.ts"), "utf8");
    const skip = src.indexOf("if (ctx.orgSettings.requireOwnLlmKey) return [];");
    expect(skip).toBeGreaterThan(-1);
    expect(skip).toBeLessThan(src.indexOf("mobileReviewConfigFromEnv()"));
  });
});

describe("callers that load only some settings columns", () => {
  it("also load requireOwnLlmKey wherever they load the key for an AI call", () => {
    const chat = readFileSync(
      join(process.cwd(), "src/app/api/scans/[scanId]/chat/route.ts"),
      "utf8",
    );
    expect(chat).toMatch(/llmApiKey: true,[\s\S]{0,120}requireOwnLlmKey: true/);
  });
});

describe("AI requests for an organization that has not added its own key", () => {
  const client = () =>
    createLlmClient({
      provider: "openai",
      baseUrl: "https://api.example.com/v1",
      apiKey: OWN_LLM_KEY_REQUIRED,
      model: "m",
    });

  it("are not sent at all: a scan's AI call answers empty", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    expect(await analyzeWithLlm(client(), "m", "system", "user")).toBe("");
    expect(fetchSpy).not.toHaveBeenCalled();
    fetchSpy.mockRestore();
  });

  it("are not sent at all: chat says to add a key", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const gen = streamChatWithLlm(client(), [{ role: "user", content: "hi" }]);
    await expect(gen.next()).rejects.toThrow("uses its own AI key");
    expect(fetchSpy).not.toHaveBeenCalled();
    fetchSpy.mockRestore();
  });
});
