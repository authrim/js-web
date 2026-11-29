import { afterEach, describe, expect, it, vi } from "vitest";
import { SocialAuthImpl } from "../../../src/direct-auth/social.js";
import type {
  AuthrimStorage,
  CryptoProvider,
  IDiagnosticLogger,
} from "@authrim/core";

function createStorage(): AuthrimStorage {
  return {
    get: vi.fn().mockResolvedValue(null),
    set: vi.fn().mockResolvedValue(undefined),
    remove: vi.fn().mockResolvedValue(undefined),
  } as unknown as AuthrimStorage;
}

describe("SocialAuthImpl diagnostics", () => {
  const originalLocation = window.location;

  afterEach(() => {
    Object.defineProperty(window, "location", {
      configurable: true,
      value: originalLocation,
    });
    vi.restoreAllMocks();
  });

  it("does not log the full callback URL when callback state is invalid", async () => {
    Object.defineProperty(window, "location", {
      configurable: true,
      value: {
        href: "https://app.example.com/callback?code=secret-code&state=secret-state",
        origin: "https://app.example.com",
        search: "?code=secret-code&state=secret-state",
      },
    });
    const logger = {
      logAuthDecision: vi.fn(),
    } as unknown as IDiagnosticLogger;
    const social = new SocialAuthImpl({
      issuer: "https://auth.example.com",
      clientId: "client-123",
      crypto: {} as CryptoProvider,
      storage: createStorage(),
      exchangeToken: vi.fn(),
    });
    social.setDiagnosticLogger(logger);

    await expect(social.handleCallback()).rejects.toMatchObject({
      code: "state_mismatch",
    });

    const serializedLogs = JSON.stringify(
      vi.mocked(logger.logAuthDecision).mock.calls,
    );
    expect(serializedLogs).not.toContain("secret-code");
    expect(serializedLogs).not.toContain("secret-state");
    expect(serializedLogs).not.toContain("https://app.example.com/callback");
  });
});
