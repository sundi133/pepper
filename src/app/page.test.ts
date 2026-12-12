import { beforeEach, describe, expect, it, vi } from "vitest";

const getSession = vi.fn();
const isPublicRegistrationEnabled = vi.fn();
const redirect = vi.fn((url: string) => {
  // next/navigation's redirect throws to stop rendering; mirror that.
  throw new Error(`NEXT_REDIRECT:${url}`);
});

vi.mock("@/lib/auth-guard", () => ({ getSession: () => getSession() }));
vi.mock("@/lib/register-user", () => ({ isPublicRegistrationEnabled: () => isPublicRegistrationEnabled() }));
vi.mock("next/navigation", () => ({ redirect: (url: string) => redirect(url) }));

import Home from "./page";
import { LandingPage } from "@/components/landing/landing-page";

describe("/ (home)", () => {
  beforeEach(() => {
    getSession.mockReset();
    isPublicRegistrationEnabled.mockReset();
    redirect.mockClear();
  });

  it("sends signed-in users to the dashboard, as before", async () => {
    getSession.mockResolvedValue({ user: { id: "u1" } });
    await expect(Home()).rejects.toThrow("NEXT_REDIRECT:/dashboard");
    expect(redirect).toHaveBeenCalledWith("/dashboard");
  });

  it("shows the landing page to signed-out visitors", async () => {
    getSession.mockResolvedValue(null);
    isPublicRegistrationEnabled.mockReturnValue(true);
    const el = await Home();
    expect(redirect).not.toHaveBeenCalled();
    expect(el.type).toBe(LandingPage);
    expect(el.props).toEqual({ registrationOpen: true });
  });

  it("treats a session without a user id as signed out", async () => {
    getSession.mockResolvedValue({ user: {} });
    isPublicRegistrationEnabled.mockReturnValue(false);
    const el = await Home();
    expect(redirect).not.toHaveBeenCalled();
    expect(el.props).toEqual({ registrationOpen: false });
  });
});
