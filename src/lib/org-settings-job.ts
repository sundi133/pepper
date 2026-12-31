import { decryptSecret } from "@/lib/token-encryption";
import { logger } from "@/lib/logger";
import { ownLlmKey } from "@/lib/llm-gateway";
import type { ScanJobData } from "@/lib/queue";

type RawOrgSettings = {
  llmProvider?: string | null;
  llmBaseUrl?: string | null;
  llmModel?: string | null;
  llmApiKey?: string | null;
  requireOwnLlmKey?: boolean | null;
  enableLlmSast?: boolean | null;
  enableLlmSecrets?: boolean | null;
  osvApiUrl?: string | null;
  vulnDbMode?: string | null;
  containerRegistryType?: string | null;
  containerRegistryUsernameEnc?: string | null;
  containerRegistryPasswordEnc?: string | null;
  containerRegistryRegion?: string | null;
} | null;

/**
 * Build the slimmed-down `orgSettings` blob that gets serialised onto a
 * BullMQ job.
 */
export function buildOrgSettingsForJob(
  orgSettings: RawOrgSettings,
  organizationId: string,
): ScanJobData["orgSettings"] {
  let containerRegistryUsername: string | undefined;
  if (orgSettings?.containerRegistryUsernameEnc) {
    try {
      containerRegistryUsername = decryptSecret(
        orgSettings.containerRegistryUsernameEnc,
      );
    } catch {
      containerRegistryUsername = undefined;
    }
  }
  let containerRegistryPassword: string | undefined;
  if (orgSettings?.containerRegistryPasswordEnc) {
    try {
      containerRegistryPassword = decryptSecret(
        orgSettings.containerRegistryPasswordEnc,
      );
    } catch {
      containerRegistryPassword = undefined;
    }
  }

  function decryptLlmApiKey(stored: string | null | undefined): string | undefined {
    if (!stored) return undefined;
    if (stored.startsWith("enc:")) {
      try {
        return decryptSecret(stored.slice(4));
      } catch (err) {
        // A saved customer secret that won't decrypt usually means the service
        // building the job has a different TOKEN_ENCRYPTION_KEY/NEXTAUTH_SECRET
        // than the one that saved it. Silently falling back to the env key hides
        // this; log it (never the key) so the misconfiguration is visible.
        logger.warn(
          {
            organizationId,
            err: err instanceof Error ? err.message : String(err),
          },
          "Could not decrypt the org LLM API key; falling back to env (check TOKEN_ENCRYPTION_KEY/NEXTAUTH_SECRET match between web and worker)",
        );
        return undefined;
      }
    }
    // Legacy plaintext value — still usable
    return stored;
  }

  // An AWS Marketplace organization uses only its own key. With none saved it
  // gets the placeholder, which is never empty, so the instance's key below
  // (and every client's own fallback) is not reached.
  const ownOnly = orgSettings?.requireOwnLlmKey === true;
  const dbKey = ownOnly
    ? ownLlmKey(orgSettings?.llmApiKey)
    : decryptLlmApiKey(orgSettings?.llmApiKey);

  return {
    llmProvider: dbKey ? (orgSettings?.llmProvider || process.env.LLM_PROVIDER || "openai") : (process.env.LLM_PROVIDER || "openai"),
    llmBaseUrl: dbKey ? (orgSettings?.llmBaseUrl || process.env.LLM_BASE_URL || "https://api.openai.com/v1") : (process.env.LLM_BASE_URL || "https://api.openai.com/v1"),
    llmModel: dbKey ? (orgSettings?.llmModel || process.env.LLM_MODEL || "gpt-4o-mini") : (process.env.LLM_MODEL || "gpt-4o-mini"),
    llmApiKey: dbKey || process.env.LLM_API_KEY,
    ...(ownOnly ? { requireOwnLlmKey: true } : {}),
    enableLlmSast: orgSettings?.enableLlmSast ?? true,
    enableLlmSecrets: orgSettings?.enableLlmSecrets ?? true,
    osvApiUrl: orgSettings?.osvApiUrl || "https://api.osv.dev",
    vulnDbMode: (orgSettings?.vulnDbMode || "online") as
      | "online"
      | "mirror"
      | "offline",
    orgId: organizationId,
    containerRegistryType: orgSettings?.containerRegistryType || undefined,
    containerRegistryUsername,
    containerRegistryPassword,
    containerRegistryRegion: orgSettings?.containerRegistryRegion || undefined,
  };
}
