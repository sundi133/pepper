import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { awsClientConfig } from "./config";

afterEach(() => vi.unstubAllEnvs());

describe("awsClientConfig", () => {
  it("uses the dedicated keys when both are set", () => {
    vi.stubEnv("AWS_MARKETPLACE_ACCESS_KEY_ID", "id");
    vi.stubEnv("AWS_MARKETPLACE_SECRET_ACCESS_KEY", "secret");
    expect(awsClientConfig()).toEqual({
      region: "us-east-1",
      credentials: { accessKeyId: "id", secretAccessKey: "secret" },
    });
  });

  it("names no keys otherwise, leaving AWS's usual lookup", () => {
    vi.stubEnv("AWS_MARKETPLACE_ACCESS_KEY_ID", "id");
    vi.stubEnv("AWS_MARKETPLACE_SECRET_ACCESS_KEY", "");
    expect(awsClientConfig()).toEqual({ region: "us-east-1" });
  });

  it("is what every AWS client in this folder is built with", () => {
    const dir = join(process.cwd(), "src/lib/aws-marketplace");
    const clients = readdirSync(dir)
      .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"))
      .flatMap((f) => readFileSync(join(dir, f), "utf8").match(/new \w+Client\([^)]*\)?/g) ?? []);
    expect(clients).toHaveLength(3);
    for (const c of clients) expect(c).toContain("awsClientConfig()");
  });
});
