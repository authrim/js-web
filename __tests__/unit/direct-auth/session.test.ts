import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { SessionAuthImpl } from "../../../src/direct-auth/session.js";
import type { HttpClient, HttpResponse, Session, User } from "@authrim/core";

function createStorageMock() {
  let store: Record<string, string> = {};
  return {
    getItem: vi.fn((key: string) => store[key] || null),
    setItem: vi.fn((key: string, value: string) => {
      store[key] = value;
    }),
    removeItem: vi.fn((key: string) => {
      delete store[key];
    }),
    clear: vi.fn(() => {
      store = {};
    }),
    get length() {
      return Object.keys(store).length;
    },
    key: vi.fn((index: number) => Object.keys(store)[index] || null),
  };
}

const localStorageMock = createStorageMock();
const sessionStorageMock = createStorageMock();

Object.defineProperty(global, "localStorage", {
  value: localStorageMock,
  writable: true,
});

Object.defineProperty(global, "sessionStorage", {
  value: sessionStorageMock,
  writable: true,
});

// Mock implementations
const createMockHttp = (): HttpClient => ({
  fetch: vi.fn(),
});

const createMockSession = (overrides?: Partial<Session>): Session => ({
  id: "session-123",
  userId: "user-123",
  createdAt: new Date().toISOString(),
  expiresAt: new Date(Date.now() + 3600000).toISOString(), // 1 hour from now
  ...overrides,
});

const createMockUser = (overrides?: Partial<User>): User => ({
  id: "user-123",
  email: "test@example.com",
  ...overrides,
});

describe("SessionAuthImpl", () => {
  let session: SessionAuthImpl;
  let mockHttp: HttpClient;

  beforeEach(() => {
    vi.useFakeTimers();
    localStorageMock.clear();
    sessionStorageMock.clear();
    vi.clearAllMocks();
    mockHttp = createMockHttp();

    session = new SessionAuthImpl({
      issuer: "https://auth.example.com",
      clientId: "test-client-id",
      http: mockHttp,
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.clearAllMocks();
  });

  describe("get", () => {
    it("should return null when no token is stored", async () => {
      const result = await session.get();

      expect(result).toBeNull();
      expect(mockHttp.fetch).not.toHaveBeenCalled();
    });

    it("should ignore legacy localStorage tokens by default", async () => {
      localStorageMock.setItem(session["storageKey"], "legacy-access-token");

      const result = await session.get();

      expect(result).toBeNull();
      expect(mockHttp.fetch).not.toHaveBeenCalled();
    });

    it("should use sessionStorage only with explicit opt-in", async () => {
      const persistedSession = new SessionAuthImpl({
        issuer: "https://auth.example.com",
        clientId: "test-client-id",
        http: mockHttp,
        tokenStorage: "sessionStorage",
      });
      persistedSession.setAccessToken("persisted-access-token");

      expect(sessionStorageMock.setItem).toHaveBeenCalledWith(
        persistedSession["storageKey"],
        "persisted-access-token",
      );
      expect(localStorageMock.setItem).not.toHaveBeenCalled();

      const reloadedSession = new SessionAuthImpl({
        issuer: "https://auth.example.com",
        clientId: "test-client-id",
        http: mockHttp,
        tokenStorage: "sessionStorage",
      });
      const mockSession = createMockSession();
      const mockUser = createMockUser();
      vi.mocked(mockHttp.fetch).mockResolvedValue({
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: { session: mockSession, user: mockUser },
      });

      const result = await reloadedSession.get();

      expect(result).toEqual(mockSession);
      expect(mockHttp.fetch).toHaveBeenCalledWith(
        "https://auth.example.com/api/v1/auth/direct/session",
        expect.objectContaining({
          headers: { Authorization: "Bearer persisted-access-token" },
        }),
      );
    });

    it("should fetch session from server using Authorization header", async () => {
      // Store a token first
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockSession = createMockSession();
      const mockUser = createMockUser();
      const mockResponse: HttpResponse<{ session: Session; user: User }> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: { session: mockSession, user: mockUser },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      const result = await session.get();

      expect(result).toEqual(mockSession);
      expect(mockHttp.fetch).toHaveBeenCalledWith(
        "https://auth.example.com/api/v1/auth/direct/session",
        {
          method: "GET",
          headers: { Authorization: "Bearer test-access-token" },
        },
      );
    });

    it("should return cached session within TTL", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockSession = createMockSession();
      const mockUser = createMockUser();
      const mockResponse: HttpResponse<{ session: Session; user: User }> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: { session: mockSession, user: mockUser },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      // First call - fetches from server
      await session.get();

      // Second call - should use cache
      const result = await session.get();

      expect(result).toEqual(mockSession);
      expect(mockHttp.fetch).toHaveBeenCalledTimes(1);
    });

    it("should refetch after cache TTL expires", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockSession = createMockSession();
      const mockUser = createMockUser();
      const mockResponse: HttpResponse<{ session: Session; user: User }> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: { session: mockSession, user: mockUser },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      // First call
      await session.get();

      // Advance time past cache TTL (1 minute + 1 second)
      vi.advanceTimersByTime(61 * 1000);

      // Second call - should fetch again
      await session.get();

      expect(mockHttp.fetch).toHaveBeenCalledTimes(2);
    });

    it("should remove token and return null when server returns 401", async () => {
      const token = "invalid-token";
      session["setAccessToken"](token);

      const mockResponse: HttpResponse<unknown> = {
        ok: false,
        status: 401,
        statusText: "Unauthorized",
        headers: {},
        data: null,
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      const result = await session.get();

      expect(result).toBeNull();
      expect(session.getToken()).toBeNull();
      expect(localStorageMock.removeItem).not.toHaveBeenCalled();
    });

    it("should return null and clear cache on error", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      vi.mocked(mockHttp.fetch).mockRejectedValue(new Error("Network error"));

      const result = await session.get();

      expect(result).toBeNull();
    });
  });

  describe("getUser", () => {
    it("should return cached user", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockSession = createMockSession();
      const mockUser = createMockUser();
      const mockResponse: HttpResponse<{ session: Session; user: User }> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: { session: mockSession, user: mockUser },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      // Fetch session first
      await session.get();

      // Get user - should use cache
      const result = await session.getUser();

      expect(result).toEqual(mockUser);
      expect(mockHttp.fetch).toHaveBeenCalledTimes(1);
    });

    it("should fetch session if no cached user", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockSession = createMockSession();
      const mockUser = createMockUser();
      const mockResponse: HttpResponse<{ session: Session; user: User }> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: { session: mockSession, user: mockUser },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      const result = await session.getUser();

      expect(result).toEqual(mockUser);
      expect(mockHttp.fetch).toHaveBeenCalledTimes(1);
    });

    it("should return null when no token stored", async () => {
      const result = await session.getUser();

      expect(result).toBeNull();
    });
  });

  describe("validate", () => {
    it("should return true for valid session", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockSession = createMockSession({
        expiresAt: new Date(Date.now() + 3600000).toISOString(), // 1 hour from now
      });
      const mockUser = createMockUser();
      const mockResponse: HttpResponse<{ session: Session; user: User }> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: { session: mockSession, user: mockUser },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      const result = await session.validate();

      expect(result).toBe(true);
    });

    it("should return false for expired session", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockSession = createMockSession({
        expiresAt: new Date(Date.now() - 1000).toISOString(), // 1 second ago
      });
      const mockUser = createMockUser();
      const mockResponse: HttpResponse<{ session: Session; user: User }> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: { session: mockSession, user: mockUser },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      const result = await session.validate();

      expect(result).toBe(false);
    });

    it("should return false when no token stored", async () => {
      const result = await session.validate();

      expect(result).toBe(false);
    });

    it("should return false on error", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      vi.mocked(mockHttp.fetch).mockRejectedValue(new Error("Network error"));

      const result = await session.validate();

      expect(result).toBe(false);
    });
  });

  describe("logout", () => {
    it("should call logout endpoint with Authorization header when token exists", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockResponse: HttpResponse<void> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: undefined,
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      await session.logout();

      expect(mockHttp.fetch).toHaveBeenCalledWith(
        "https://auth.example.com/api/v1/auth/direct/logout",
        expect.objectContaining({
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: "Bearer test-access-token",
          },
        }),
      );
    });

    it("should not call server when no token exists", async () => {
      await session.logout();

      expect(mockHttp.fetch).not.toHaveBeenCalled();
    });

    it("should remove stored token after logout", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockResponse: HttpResponse<void> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: undefined,
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      await session.logout();

      expect(session.getToken()).toBeNull();
      expect(localStorageMock.removeItem).not.toHaveBeenCalled();
    });

    it("should include revokeTokens option", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockResponse: HttpResponse<void> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: undefined,
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      await session.logout({ revokeTokens: true });

      expect(mockHttp.fetch).toHaveBeenCalledWith(
        expect.any(String),
        expect.objectContaining({
          body: expect.stringContaining('"revoke_tokens":true'),
        }),
      );
    });

    it("should include logoutScope option as logout_scope", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockResponse: HttpResponse<void> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: undefined,
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      await session.logout({ logoutScope: "global" });

      expect(mockHttp.fetch).toHaveBeenCalledWith(
        expect.any(String),
        expect.objectContaining({
          body: expect.stringContaining('"logout_scope":"global"'),
        }),
      );
    });

    it("should clear cache after logout", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      // Setup: first get a session to populate cache
      const mockSession = createMockSession();
      const mockUser = createMockUser();
      const getResponse: HttpResponse<{ session: Session; user: User }> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: { session: mockSession, user: mockUser },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValueOnce(getResponse);
      await session.get();

      // Setup logout
      const logoutResponse: HttpResponse<void> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: undefined,
      };
      vi.mocked(mockHttp.fetch).mockResolvedValueOnce(logoutResponse);

      // Logout
      await session.logout();

      // Token should be removed, so get should return null
      const result = await session.get();
      expect(result).toBeNull();
    });

    it("should not throw on logout error", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      vi.mocked(mockHttp.fetch).mockRejectedValue(new Error("Network error"));

      // Should not throw
      await expect(session.logout()).resolves.not.toThrow();
    });

    it("should redirect when redirectUri is specified", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockResponse: HttpResponse<void> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: undefined,
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      // Mock window.location
      const originalLocation = window.location;
      const mockLocation = { href: "" };
      Object.defineProperty(window, "location", {
        value: mockLocation,
        writable: true,
      });

      await session.logout({
        redirectUri: "https://example.com/logout-callback",
      });

      expect(mockLocation.href).toBe("https://example.com/logout-callback");

      // Restore
      Object.defineProperty(window, "location", {
        value: originalLocation,
        writable: true,
      });
    });
  });

  describe("exchangeToken", () => {
    it("should exchange direct auth artifact and store access_token in memory", async () => {
      const mockResponse: HttpResponse<{
        access_token: string;
        token_type: "Bearer";
        expires_in: number;
      }> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: {
          access_token: "new-access-token",
          token_type: "Bearer",
          expires_in: 3600,
        },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      const result = await session.exchangeToken(
        "auth-code-123",
        "code-verifier-123",
      );

      expect(result).toEqual({
        tokens: {
          access_token: "new-access-token",
          token_type: "Bearer",
          expires_in: 3600,
        },
      });

      expect(localStorageMock.setItem).not.toHaveBeenCalled();

      expect(mockHttp.fetch).toHaveBeenCalledWith(
        "https://auth.example.com/token",
        expect.objectContaining({
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: expect.stringContaining(
            "grant_type=urn%3Aauthrim%3Aparams%3Aoauth%3Agrant-type%3Adirect-auth-finish",
          ),
        }),
      );
    });

    it("should not persist or log token_session token material by default", async () => {
      const logger = {
        logAuthDecision: vi.fn(),
        logTokenValidation: vi.fn(),
        getDiagnosticSessionId: vi.fn(() => "diagnostic-session"),
        isEnabled: vi.fn(() => true),
      };
      session.setDiagnosticLogger(logger);
      const mockResponse: HttpResponse<{
        access_token: string;
        refresh_token: string;
        id_token: string;
        token_type: "DPoP";
        expires_in: number;
      }> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: {
          access_token: "access-token-secret",
          refresh_token: "refresh-token-secret",
          id_token: "id-token-secret",
          token_type: "DPoP",
          expires_in: 3600,
        },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      await session.exchangeToken("auth-code-123", "code-verifier-123", true);

      expect(localStorageMock.setItem).not.toHaveBeenCalled();
      expect(sessionStorageMock.setItem).not.toHaveBeenCalled();
      expect(JSON.stringify(logger.logAuthDecision.mock.calls)).not.toContain(
        "access-token-secret",
      );
      expect(JSON.stringify(logger.logAuthDecision.mock.calls)).not.toContain(
        "refresh-token-secret",
      );
      expect(JSON.stringify(logger.logAuthDecision.mock.calls)).not.toContain(
        "id-token-secret",
      );
    });

    it("should keep refresh tokens memory-only by default and refresh the access token", async () => {
      vi.mocked(mockHttp.fetch)
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          data: {
            access_token: "access-token-1",
            refresh_token: "refresh-token-1",
            token_type: "DPoP",
            expires_in: 3600,
          },
        })
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          data: {
            access_token: "access-token-2",
            refresh_token: "refresh-token-2",
            token_type: "DPoP",
            expires_in: 3600,
          },
        });

      await session.exchangeToken("auth-code-123", "code-verifier-123", true);
      const refreshed = await session.refreshAccessToken();

      expect(refreshed).toBe("access-token-2");
      expect(session.getToken()).toBe("access-token-2");
      expect(sessionStorageMock.setItem).not.toHaveBeenCalled();
      expect(localStorageMock.setItem).not.toHaveBeenCalled();
      expect(mockHttp.fetch).toHaveBeenLastCalledWith(
        "https://auth.example.com/token",
        expect.objectContaining({
          method: "POST",
          body: expect.stringContaining("grant_type=refresh_token"),
        }),
      );
      expect(
        String(vi.mocked(mockHttp.fetch).mock.calls[1][1]?.body),
      ).toContain("refresh_token=refresh-token-1");
    });

    it("should retry refresh token DPoP nonce challenges once", async () => {
      const dpop = {
        required: true,
        generateProof: vi
          .fn()
          .mockResolvedValueOnce("proof-exchange")
          .mockResolvedValueOnce("proof-refresh-1")
          .mockResolvedValueOnce("proof-refresh-2"),
        handleNonce: vi.fn(),
      };
      const dpopSession = new SessionAuthImpl({
        issuer: "https://auth.example.com",
        clientId: "test-client-id",
        http: mockHttp,
        tokenRequestDPoP: dpop,
      });
      vi.mocked(mockHttp.fetch)
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          data: {
            access_token: "access-token-1",
            refresh_token: "refresh-token-1",
            token_type: "DPoP",
            expires_in: 3600,
          },
        })
        .mockResolvedValueOnce({
          ok: false,
          status: 401,
          statusText: "Unauthorized",
          headers: { "dpop-nonce": "refresh-nonce" },
          data: { error: "use_dpop_nonce" },
        })
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          data: {
            access_token: "access-token-2",
            token_type: "DPoP",
            expires_in: 3600,
          },
        });

      await dpopSession.exchangeToken(
        "auth-code-123",
        "code-verifier-123",
        true,
      );
      const refreshed = await dpopSession.refreshAccessToken();

      expect(refreshed).toBe("access-token-2");
      expect(dpop.handleNonce).toHaveBeenCalledWith("refresh-nonce");
      expect(vi.mocked(mockHttp.fetch).mock.calls[2][1]?.headers).toMatchObject(
        {
          DPoP: "proof-refresh-2",
        },
      );
    });

    it("should clear token state on refresh token reuse detection", async () => {
      vi.mocked(mockHttp.fetch)
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          data: {
            access_token: "access-token-1",
            refresh_token: "refresh-token-1",
            token_type: "DPoP",
            expires_in: 3600,
          },
        })
        .mockResolvedValueOnce({
          ok: false,
          status: 400,
          statusText: "Bad Request",
          headers: {},
          data: {
            error: "refresh_token_reuse_detected",
            error_description: "Refresh token reuse detected",
          },
        });

      await session.exchangeToken("auth-code-123", "code-verifier-123", true);

      await expect(session.refreshAccessToken()).rejects.toMatchObject({
        code: "refresh_token_reuse_detected",
      });
      expect(session.getToken()).toBeNull();
    });

    it("should request offline access without changing the target resource", async () => {
      const mockResponse: HttpResponse<{
        access_token: string;
        token_type: "Bearer";
        expires_in: number;
      }> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: {
          access_token: "new-access-token",
          token_type: "Bearer",
          expires_in: 3600,
        },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      await session.exchangeToken("auth-code-123", "code-verifier-123", true);

      expect(mockHttp.fetch).toHaveBeenCalledWith(
        expect.any(String),
        expect.objectContaining({
          body: expect.stringContaining("scope=openid+profile+offline_access"),
        }),
      );
    });

    it("should attach DPoP proof and retry one token endpoint nonce challenge", async () => {
      const dpop = {
        required: true,
        generateProof: vi
          .fn()
          .mockResolvedValueOnce("proof-1")
          .mockResolvedValueOnce("proof-2"),
        handleNonce: vi.fn(),
      };
      const dpopSession = new SessionAuthImpl({
        issuer: "https://auth.example.com",
        clientId: "test-client-id",
        http: mockHttp,
        tokenRequestDPoP: dpop,
      });
      vi.mocked(mockHttp.fetch)
        .mockResolvedValueOnce({
          ok: false,
          status: 400,
          statusText: "Bad Request",
          headers: { "dpop-nonce": "nonce-1" },
          data: { error: "use_dpop_nonce" },
        } as HttpResponse)
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          data: {
            access_token: "new-access-token",
            token_type: "DPoP",
            expires_in: 3600,
          },
        } as HttpResponse);

      const result = await dpopSession.exchangeToken(
        "auth-code-123",
        "code-verifier-123",
      );

      expect(result.tokens?.access_token).toBe("new-access-token");
      expect(dpop.handleNonce).toHaveBeenCalledWith("nonce-1");
      expect(dpop.generateProof).toHaveBeenNthCalledWith(1, undefined);
      expect(dpop.generateProof).toHaveBeenNthCalledWith(2, "nonce-1");
      expect(mockHttp.fetch).toHaveBeenNthCalledWith(
        1,
        "https://auth.example.com/token",
        expect.objectContaining({
          headers: expect.objectContaining({ DPoP: "proof-1" }),
        }),
      );
      expect(mockHttp.fetch).toHaveBeenNthCalledWith(
        2,
        "https://auth.example.com/token",
        expect.objectContaining({
          headers: expect.objectContaining({ DPoP: "proof-2" }),
        }),
      );
    });

    it("should throw structured DPoP binding errors from token exchange", async () => {
      vi.mocked(mockHttp.fetch).mockResolvedValue({
        ok: false,
        status: 400,
        statusText: "Bad Request",
        headers: {},
        data: {
          error: "dpop_replay_rejected",
          error_description: "DPoP proof replay was rejected",
        },
      } as HttpResponse);

      await expect(
        session.exchangeToken("auth-code-123", "code-verifier-123"),
      ).rejects.toMatchObject({
        code: "dpop_replay_rejected",
        message: "DPoP proof replay was rejected",
      });
    });

    it("should not create a Direct Auth session cache from token response", async () => {
      const mockResponse: HttpResponse<{
        access_token: string;
        token_type: "Bearer";
        expires_in: number;
      }> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: {
          access_token: "new-access-token",
          token_type: "Bearer",
          expires_in: 3600,
        },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      await session.exchangeToken("auth-code-123", "code-verifier-123");

      // Canonical token responses do not carry Direct Auth session bootstrap data.
      const cachedSession = await session.get();
      expect(cachedSession).toBeNull();
      expect(mockHttp.fetch).toHaveBeenCalledTimes(2);
    });

    it("should throw error for invalid_grant", async () => {
      const mockResponse: HttpResponse<{
        error: string;
        error_description: string;
      }> = {
        ok: false,
        status: 400,
        statusText: "Bad Request",
        headers: {},
        data: {
          error: "invalid_grant",
          error_description: "The authorization code is invalid",
        },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      await expect(
        session.exchangeToken("invalid-code", "verifier"),
      ).rejects.toThrow("The authorization code is invalid");
    });

    it("should throw error for expired_token", async () => {
      const mockResponse: HttpResponse<{
        error: string;
        error_description: string;
      }> = {
        ok: false,
        status: 400,
        statusText: "Bad Request",
        headers: {},
        data: {
          error: "expired_token",
          error_description: "The authorization code has expired",
        },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      await expect(
        session.exchangeToken("expired-code", "verifier"),
      ).rejects.toThrow("The authorization code has expired");
    });

    it("should throw generic error for unknown errors", async () => {
      const mockResponse: HttpResponse<unknown> = {
        ok: false,
        status: 500,
        statusText: "Internal Server Error",
        headers: {},
        data: null,
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      await expect(session.exchangeToken("code", "verifier")).rejects.toThrow(
        "Failed to exchange authorization code for tokens",
      );
    });
  });

  describe("refresh", () => {
    it("should clear cache and fetch new session", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockSession1 = createMockSession({ id: "session-1" });
      const mockSession2 = createMockSession({ id: "session-2" });
      const mockUser = createMockUser();

      vi.mocked(mockHttp.fetch)
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          data: { session: mockSession1, user: mockUser },
        })
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          data: { session: mockSession2, user: mockUser },
        });

      // First call
      await session.get();

      // Refresh - should fetch new session even within cache TTL
      const result = await session.refresh();

      expect(result).toEqual(mockSession2);
      expect(mockHttp.fetch).toHaveBeenCalledTimes(2);
    });
  });

  describe("isAuthenticated", () => {
    it("should return true when session exists", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockSession = createMockSession();
      const mockUser = createMockUser();
      const mockResponse: HttpResponse<{ session: Session; user: User }> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: { session: mockSession, user: mockUser },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      const result = await session.isAuthenticated();

      expect(result).toBe(true);
    });

    it("should return false when no token stored", async () => {
      const result = await session.isAuthenticated();

      expect(result).toBe(false);
      expect(mockHttp.fetch).not.toHaveBeenCalled();
    });

    it("should return false when session validation fails", async () => {
      const token = "invalid-token";
      session["setAccessToken"](token);

      const mockResponse: HttpResponse<unknown> = {
        ok: false,
        status: 401,
        statusText: "Unauthorized",
        headers: {},
        data: null,
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      const result = await session.isAuthenticated();

      expect(result).toBe(false);
    });
  });

  describe("clearCache", () => {
    it("should clear cached session and user", async () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const mockSession = createMockSession();
      const mockUser = createMockUser();
      const mockResponse: HttpResponse<{ session: Session; user: User }> = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: { session: mockSession, user: mockUser },
      };
      vi.mocked(mockHttp.fetch).mockResolvedValue(mockResponse);

      // Populate cache
      await session.get();
      expect(mockHttp.fetch).toHaveBeenCalledTimes(1);

      // Clear cache
      session.clearCache();

      // Next get should fetch again
      await session.get();
      expect(mockHttp.fetch).toHaveBeenCalledTimes(2);
    });
  });

  describe("getToken", () => {
    it("should return stored token", () => {
      const token = "test-access-token";
      session["setAccessToken"](token);

      const result = session.getToken();

      expect(result).toBe(token);
    });

    it("should return null when no token stored", () => {
      const result = session.getToken();

      expect(result).toBeNull();
    });
  });

  describe("logout concurrency and tenant isolation", () => {
    it("should reject an in-flight refreshAccessToken when logout completes first without resurrecting tokens", async () => {
      let resolveRefreshFetch!: (value: HttpResponse<{
        access_token: string;
        refresh_token: string;
        token_type: "DPoP";
        expires_in: number;
      }>) => void;

      vi.mocked(mockHttp.fetch)
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          data: {
            access_token: "initial-access-token",
            refresh_token: "initial-refresh-token",
            token_type: "DPoP",
            expires_in: 3600,
          },
        })
        .mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveRefreshFetch = resolve;
            }),
        )
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          data: undefined,
        });

      await session.exchangeToken("auth-code-123", "code-verifier-123", true);
      const refreshTask = session.refreshAccessToken();
      await session.logout();

      resolveRefreshFetch({
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: {
          access_token: "resurrected-access-token",
          refresh_token: "resurrected-refresh-token",
          token_type: "DPoP",
          expires_in: 3600,
        },
      });

      await expect(refreshTask).rejects.toMatchObject({
        code: "invalid_state",
      });
      expect(session.getToken()).toBeNull();
    });

    it("should isolate session storage keys by tenantId while preserving default key without tenantId", () => {
      const defaultSession = new SessionAuthImpl({
        issuer: "https://auth.example.com",
        clientId: "test-client-id",
        http: mockHttp,
      });
      const tenantASession = new SessionAuthImpl({
        issuer: "https://auth.example.com",
        clientId: "test-client-id",
        tenantId: "tenant-a",
        http: mockHttp,
      });
      const tenantBSession = new SessionAuthImpl({
        issuer: "https://auth.example.com",
        clientId: "test-client-id",
        tenantId: "tenant-b",
        http: mockHttp,
      });

      expect(defaultSession.getStorageKey()).toBe(session.getStorageKey());
      expect(tenantASession.getStorageKey()).not.toBe(defaultSession.getStorageKey());
      expect(tenantASession.getStorageKey()).not.toBe(tenantBSession.getStorageKey());
    });

    it("Y-02: prevents an earlier slow session read from rolling back a newer cached session/user", async () => {
      const cookieSessionManager = new SessionAuthImpl({
        issuer: "https://auth.example.com",
        clientId: "test-client-id",
        http: mockHttp,
        cookieSession: {
          exchangeEndpoint: "/authrim/session/exchange",
          sessionEndpoint: "/authrim/session",
          logoutEndpoint: "/authrim/session/logout",
        },
      });

      const resolvers: Array<(res: HttpResponse) => void> = [];
      vi.mocked(mockHttp.fetch).mockImplementation(
        () =>
          new Promise<HttpResponse>((res) => {
            resolvers.push(res);
          }),
      );

      // Start Read #1 (slow) and Read #2 (fast) concurrently while cache is empty
      const read1 = cookieSessionManager.get();
      const read2 = cookieSessionManager.get();
      expect(resolvers).toHaveLength(2);

      // Read #2 resolves FIRST with `latest`
      resolvers[1]!({
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: {
          session: {
            id: "sess-latest",
            userId: "user-1",
            createdAt: "2026-01-01T00:00:00Z",
            expiresAt: "2099-01-01T00:00:00Z",
          },
          user: { id: "user-1", email: "latest@example.com", name: "latest" },
        },
      });
      await read2;
      expect((await cookieSessionManager.getUser())?.name).toBe("latest");

      // Read #1 resolves LATER with `earlier` -> MUST NOT roll back cache!
      resolvers[0]!({
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        data: {
          session: {
            id: "sess-earlier",
            userId: "user-1",
            createdAt: "2026-01-01T00:00:00Z",
            expiresAt: "2099-01-01T00:00:00Z",
          },
          user: { id: "user-1", email: "earlier@example.com", name: "earlier" },
        },
      });
      await read1;

      expect((await cookieSessionManager.getUser())?.name).toBe("latest");
      expect((await cookieSessionManager.get())?.id).toBe("sess-latest");
      expect(resolvers).toHaveLength(2);
    });
  });
});
