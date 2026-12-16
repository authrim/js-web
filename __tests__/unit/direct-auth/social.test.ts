import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { SocialAuthImpl } from "../../../src/direct-auth/social.js";
import type {
  CryptoProvider,
  AuthrimStorage,
  Session,
  User,
} from "@authrim/core";

// Mock implementations
const createMockCrypto = (): CryptoProvider => ({
  randomBytes: vi.fn().mockReturnValue(new Uint8Array(32).fill(1)),
  sha256: vi.fn().mockResolvedValue(new Uint8Array(32).fill(2)),
});

const createMockStorage = (): AuthrimStorage => {
  const store = new Map<string, string>();
  return {
    get: vi.fn((key: string) => Promise.resolve(store.get(key) ?? null)),
    set: vi.fn((key: string, value: string) => {
      store.set(key, value);
      return Promise.resolve();
    }),
    remove: vi.fn((key: string) => {
      store.delete(key);
      return Promise.resolve();
    }),
    clear: vi.fn(() => {
      store.clear();
      return Promise.resolve();
    }),
  };
};

const createMockExchangeToken = () =>
  vi.fn().mockResolvedValue({
    session: { id: "session-123", expiresAt: Date.now() + 3600000 } as Session,
    user: { id: "user-123", email: "test@example.com" } as User,
  });

describe("SocialAuthImpl", () => {
  let social: SocialAuthImpl;
  let mockCrypto: CryptoProvider;
  let mockStorage: AuthrimStorage;
  let mockExchangeToken: ReturnType<typeof createMockExchangeToken>;

  // Store original window objects
  let originalLocation: Location;
  let originalOpen: typeof window.open;
  let originalScreen: Screen;
  let originalHistory: History;

  beforeEach(() => {
    vi.useFakeTimers();
    mockCrypto = createMockCrypto();
    mockStorage = createMockStorage();
    mockExchangeToken = createMockExchangeToken();

    // Store originals
    originalLocation = window.location;
    originalOpen = window.open;
    originalScreen = window.screen;
    originalHistory = window.history;

    // Mock window.screen
    Object.defineProperty(window, "screen", {
      value: { width: 1920, height: 1080 },
      writable: true,
    });

    // Mock window.history
    Object.defineProperty(window, "history", {
      value: { replaceState: vi.fn() },
      writable: true,
    });

    // Mock window.open
    window.open = vi.fn();

    social = new SocialAuthImpl({
      issuer: "https://auth.example.com",
      clientId: "test-client-id",
      crypto: mockCrypto,
      storage: mockStorage,
      exchangeToken: mockExchangeToken,
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.clearAllMocks();

    // Restore originals
    Object.defineProperty(window, "location", {
      value: originalLocation,
      writable: true,
    });
    window.open = originalOpen;
    Object.defineProperty(window, "screen", {
      value: originalScreen,
      writable: true,
    });
    Object.defineProperty(window, "history", {
      value: originalHistory,
      writable: true,
    });
  });

  it.each([{ state: "custom" }, { scopes: ["email"] }])(
    "rejects unsupported Social overrides instead of silently dropping them: %s",
    async (options) => {
      await expect(
        social.loginWithPopup("google", options),
      ).rejects.toMatchObject({ code: "configuration_error" });
      await expect(
        social.loginWithRedirect("google", options),
      ).rejects.toMatchObject({ code: "configuration_error" });
      expect(window.open).not.toHaveBeenCalled();
    },
  );

  describe("getSupportedProviders", () => {
    it("should return list of supported providers", () => {
      const providers = social.getSupportedProviders();

      expect(providers).toContain("google");
      expect(providers).toContain("github");
      expect(providers).toContain("apple");
      expect(providers).toContain("microsoft");
      expect(providers).toContain("facebook");
    });
  });

  describe("hasCallbackParams", () => {
    it("should return true when code param is present", () => {
      Object.defineProperty(window, "location", {
        value: {
          ...window.location,
          search: "?code=abc123",
        },
        writable: true,
      });

      expect(social.hasCallbackParams()).toBe(true);
    });

    it("should return true when error param is present", () => {
      Object.defineProperty(window, "location", {
        value: {
          ...window.location,
          search: "?error=access_denied",
        },
        writable: true,
      });

      expect(social.hasCallbackParams()).toBe(true);
    });

    it("should return false when no callback params", () => {
      Object.defineProperty(window, "location", {
        value: {
          ...window.location,
          search: "",
        },
        writable: true,
      });

      expect(social.hasCallbackParams()).toBe(false);
    });
  });

  describe("loginWithPopup", () => {
    it("should return error when popup is blocked", async () => {
      vi.mocked(window.open).mockReturnValue(null);

      const result = await social.loginWithPopup("google");

      expect(result.success).toBe(false);
      expect(result.error?.error).toBe("popup_blocked");
      expect(result.error?.code).toBe("AR004001");
    });

    it("should open popup with correct URL", async () => {
      const mockPopup = {
        closed: false,
        close: vi.fn(),
      };
      vi.mocked(window.open).mockReturnValue(mockPopup as unknown as Window);

      // Start the login but don't await yet
      const promise = social.loginWithPopup("google");

      // Wait for async PKCE generation
      await vi.advanceTimersByTimeAsync(50);

      expect(window.open).toHaveBeenCalledWith(
        expect.stringContaining(
          "https://auth.example.com/auth/external/google/start",
        ),
        "authrim_social_popup",
        expect.any(String),
      );

      // Verify URL contains expected parameters
      const callArgs = vi.mocked(window.open).mock.calls[0];
      const url = callArgs[0] as string;
      expect(url).toContain("redirect_uri=");

      // Close popup to end the test
      mockPopup.closed = true;
      await vi.advanceTimersByTimeAsync(600);

      const result = await promise;
      expect(result.success).toBe(false);
      expect(result.error?.error).toBe("popup_closed");
    });

    it("should store state and code verifier", async () => {
      const mockPopup = {
        closed: false,
        close: vi.fn(),
      };
      vi.mocked(window.open).mockReturnValue(mockPopup as unknown as Window);

      const promise = social.loginWithPopup("github");

      // Wait for async PKCE generation and storage
      await vi.advanceTimersByTimeAsync(50);

      expect(mockStorage.set).toHaveBeenCalledWith(
        "authrim:direct:social:state",
        expect.any(String),
      );
      expect(mockStorage.set).toHaveBeenCalledWith(
        "authrim:direct:social:code_verifier",
        expect.any(String),
      );
      expect(mockStorage.set).toHaveBeenCalledWith(
        "authrim:direct:social:provider",
        "github",
      );

      // Close popup to end the test
      mockPopup.closed = true;
      await vi.advanceTimersByTimeAsync(600);
      await promise;
    });

    it("should return popup_closed error when popup is closed", async () => {
      const mockPopup = {
        closed: false,
        close: vi.fn(),
      };
      vi.mocked(window.open).mockReturnValue(mockPopup as unknown as Window);

      const promise = social.loginWithPopup("google");

      // Wait for async PKCE generation
      await vi.advanceTimersByTimeAsync(50);

      // Simulate popup being closed
      mockPopup.closed = true;
      await vi.advanceTimersByTimeAsync(600);

      const result = await promise;

      expect(result.success).toBe(false);
      expect(result.error?.error).toBe("popup_closed");
      expect(result.error?.code).toBe("AR004002");
    });

    it("should include login_hint in URL", async () => {
      const mockPopup = {
        closed: false,
        close: vi.fn(),
      };
      vi.mocked(window.open).mockReturnValue(mockPopup as unknown as Window);

      const promise = social.loginWithPopup("google", {
        loginHint: "user@example.com",
      });

      // Wait for async PKCE generation
      await vi.advanceTimersByTimeAsync(50);

      const callArgs = vi.mocked(window.open).mock.calls[0];
      const url = callArgs[0] as string;
      expect(url).toContain("login_hint=user%40example.com");

      // Close popup to end the test
      mockPopup.closed = true;
      await vi.advanceTimersByTimeAsync(600);
      await promise;
    });
  });

  describe("loginWithRedirect", () => {
    let mockLocation: { href: string; origin: string; search: string };

    beforeEach(() => {
      // Create a mock location object that captures href assignments
      mockLocation = {
        href: "http://localhost:3000/",
        origin: "http://localhost:3000",
        search: "",
      };

      // Delete and redefine window.location to make it writable
      // @ts-expect-error - deleting location for testing purposes
      delete window.location;
      window.location = mockLocation as unknown as Location;
    });

    it("should redirect to External IdP start URL", async () => {
      await social.loginWithRedirect("google");

      expect(mockLocation.href).toContain(
        "https://auth.example.com/auth/external/google/start",
      );
      expect(mockLocation.href).toContain("redirect_uri=");
    });

    it("should store state for later verification", async () => {
      await social.loginWithRedirect("github");

      expect(mockStorage.set).toHaveBeenCalledWith(
        "authrim:direct:social:state",
        expect.any(String),
      );
      expect(mockStorage.set).toHaveBeenCalledWith(
        "authrim:direct:social:code_verifier",
        expect.any(String),
      );
      expect(mockStorage.set).toHaveBeenCalledWith(
        "authrim:direct:social:provider",
        "github",
      );
      expect(mockStorage.set).toHaveBeenCalledWith(
        "authrim:direct:social:redirect_uri",
        expect.any(String),
      );
    });

    it("should use custom redirect URI when provided", async () => {
      await social.loginWithRedirect("google", {
        redirectUri: "https://myapp.com/callback",
      });

      expect(mockLocation.href).toContain(
        "redirect_uri=https%3A%2F%2Fmyapp.com%2Fcallback",
      );
    });
  });

  describe("handleCallback", () => {
    beforeEach(async () => {
      await mockStorage.set("authrim:direct:social:state", "test-state");
    });
    it("should return error when error param is present", async () => {
      Object.defineProperty(window, "location", {
        value: {
          ...window.location,
          search:
            "?error=access_denied&error_description=User+cancelled&state=test-state",
        },
        writable: true,
      });

      const result = await social.handleCallback();

      expect(result.success).toBe(false);
      expect(result.error?.error).toBe("access_denied");
      expect(result.error?.error_description).toBe("User cancelled");
    });

    it("should return error when code param is missing", async () => {
      Object.defineProperty(window, "location", {
        value: {
          ...window.location,
          search: "?state=test-state", // Bound callback without a code
        },
        writable: true,
      });

      const result = await social.handleCallback();

      expect(result.success).toBe(false);
      expect(result.error?.error).toBe("invalid_response");
      expect(result.error?.code).toBe("AR004004");
    });

    it("should successfully handle External IdP callback", async () => {
      // Store code_verifier first
      await mockStorage.set(
        "authrim:direct:social:code_verifier",
        "test-verifier",
      );
      await mockStorage.set("authrim:direct:social:provider", "google");

      Object.defineProperty(window, "location", {
        value: {
          origin: "http://localhost:3000",
          href: "https://example.com/callback?code=test-code",
          search: "?code=test-code&state=test-state",
        },
        writable: true,
      });

      const result = await social.handleCallback();

      expect(result.success).toBe(true);
      expect(result.session).toBeDefined();
      expect(result.user).toBeDefined();
      expect(mockExchangeToken).toHaveBeenCalledWith(
        "test-code",
        "test-verifier",
        "google",
      );
    });

    it("should clear URL params after callback", async () => {
      // Store code_verifier first
      await mockStorage.set(
        "authrim:direct:social:code_verifier",
        "test-verifier",
      );
      await mockStorage.set("authrim:direct:social:provider", "google");

      Object.defineProperty(window, "location", {
        value: {
          origin: "http://localhost:3000",
          href: "https://example.com/callback?code=test-code",
          search: "?code=test-code&state=test-state",
        },
        writable: true,
      });

      await social.handleCallback();

      expect(window.history.replaceState).toHaveBeenCalled();
    });
  });

  it.each([
    "?code=a&state=expected&state=other",
    "?code=a&handoff_token=b&state=expected",
  ])("rejects ambiguous callbacks: %s", async (search) => {
    await mockStorage.set("authrim:direct:social:state", "expected");
    Object.defineProperty(window, "location", {
      value: { ...window.location, search },
      writable: true,
    });
    await expect(social.handleCallback()).rejects.toMatchObject({
      code: "invalid_response",
    });
    expect(mockExchangeToken).not.toHaveBeenCalled();
  });

  describe("popup message handling", () => {
    it("should ignore messages from different origins", async () => {
      const mockPopup = {
        closed: false,
        close: vi.fn(),
      };
      vi.mocked(window.open).mockReturnValue(mockPopup as unknown as Window);

      const promise = social.loginWithPopup("google");

      // Wait for async PKCE generation
      await vi.advanceTimersByTimeAsync(50);

      // Simulate message from different origin
      const event = new MessageEvent("message", {
        source: mockPopup as unknown as Window,
        origin: "https://evil.com",
        data: {
          type: "authrim:social:callback",
          state: await mockStorage.get("authrim:direct:social:state"),
          external_auth: "success",
        },
      });
      window.dispatchEvent(event);

      // Popup should still be waiting
      mockPopup.closed = true;
      await vi.advanceTimersByTimeAsync(600);

      const result = await promise;
      expect(result.success).toBe(false);
      expect(result.error?.error).toBe("popup_closed");
    });

    it("should ignore messages with wrong type", async () => {
      const mockPopup = {
        closed: false,
        close: vi.fn(),
      };
      vi.mocked(window.open).mockReturnValue(mockPopup as unknown as Window);

      const promise = social.loginWithPopup("google");

      // Wait for async PKCE generation
      await vi.advanceTimersByTimeAsync(50);

      // Simulate message with wrong type
      const event = new MessageEvent("message", {
        source: mockPopup as unknown as Window,
        origin: "http://localhost:3000",
        data: {
          type: "wrong-type",
          external_auth: "success",
        },
      });
      window.dispatchEvent(event);

      // Popup should still be waiting
      mockPopup.closed = true;
      await vi.advanceTimersByTimeAsync(600);

      const result = await promise;
      expect(result.success).toBe(false);
      expect(result.error?.error).toBe("popup_closed");
    });

    it("should handle successful popup callback", async () => {
      // Use real timers for this test to properly handle async message handler
      vi.useRealTimers();

      const mockPopup = {
        closed: false,
        close: vi.fn(),
      };
      vi.mocked(window.open).mockReturnValue(mockPopup as unknown as Window);

      const promise = social.loginWithPopup("google");

      // Wait for state to be stored
      await new Promise((resolve) => setTimeout(resolve, 10));

      // Simulate successful callback message with authorization code
      const event = new MessageEvent("message", {
        source: mockPopup as unknown as Window,
        origin: "http://localhost:3000",
        data: {
          type: "authrim:social:callback",
          state: await mockStorage.get("authrim:direct:social:state"),
          code: "test-auth-code",
        },
      });
      window.dispatchEvent(event);

      // Wait for async event handler to complete
      await new Promise((resolve) => setTimeout(resolve, 10));

      const result = await promise;

      expect(result.success).toBe(true);
      expect(result.session).toBeDefined();
      expect(result.user).toBeDefined();
      expect(mockExchangeToken).toHaveBeenCalledWith(
        "test-auth-code",
        expect.any(String),
        "google",
      );

      // Restore fake timers for other tests
      vi.useFakeTimers();
    });

    it("should handle popup callback with error", async () => {
      // Use real timers for this test to properly handle async message handler
      vi.useRealTimers();

      const mockPopup = {
        closed: false,
        close: vi.fn(),
      };
      vi.mocked(window.open).mockReturnValue(mockPopup as unknown as Window);

      const promise = social.loginWithPopup("google");

      // Wait for async PKCE generation
      await new Promise((resolve) => setTimeout(resolve, 10));

      // Simulate error callback message
      const event = new MessageEvent("message", {
        source: mockPopup as unknown as Window,
        origin: "http://localhost:3000",
        data: {
          type: "authrim:social:callback",
          state: await mockStorage.get("authrim:direct:social:state"),
          error: "access_denied",
          error_description: "User denied access",
        },
      });
      window.dispatchEvent(event);

      // Wait for async event handler to complete
      await new Promise((resolve) => setTimeout(resolve, 10));

      const result = await promise;

      expect(result.success).toBe(false);
      expect(result.error?.error).toBe("access_denied");

      // Restore fake timers for other tests
      vi.useFakeTimers();
    });

    it("should handle popup callback with missing code", async () => {
      // Use real timers for this test to properly handle async message handler
      vi.useRealTimers();

      const mockPopup = {
        closed: false,
        close: vi.fn(),
      };
      vi.mocked(window.open).mockReturnValue(mockPopup as unknown as Window);

      const promise = social.loginWithPopup("google");

      // Wait for state to be stored
      await new Promise((resolve) => setTimeout(resolve, 10));

      // Simulate callback without code
      const event = new MessageEvent("message", {
        source: mockPopup as unknown as Window,
        origin: "http://localhost:3000",
        data: {
          type: "authrim:social:callback",
          state: await mockStorage.get("authrim:direct:social:state"),
        },
      });
      window.dispatchEvent(event);

      // Wait for async event handler to complete
      await new Promise((resolve) => setTimeout(resolve, 10));

      const result = await promise;

      expect(result.success).toBe(false);
      expect(result.error?.error).toBe("invalid_response");
      expect(result.error?.code).toBe("AR004004");

      // Restore fake timers for other tests
      vi.useFakeTimers();
    });

    it("V-02: rejects concurrent loginWithPopup calls with interaction_in_progress without hanging promises or leaking timers, and releases lock across all exit paths", async () => {
      const googlePopup = {
        closed: false,
        close: vi.fn(),
      };
      const githubPopup = {
        closed: false,
        close: vi.fn(),
      };
      vi.mocked(window.open)
        .mockReturnValueOnce(googlePopup as unknown as Window)
        .mockReturnValueOnce(null)
        .mockReturnValueOnce(githubPopup as unknown as Window);

      // 1. Start Google popup login
      const googlePromise = social.loginWithPopup("google");

      // 2. Concurrent GitHub popup attempt BEFORE Google even finishes async PKCE setup -> rejected immediately!
      await expect(social.loginWithPopup("github")).rejects.toMatchObject({
        code: "interaction_in_progress",
      });

      await vi.advanceTimersByTimeAsync(50);
      expect(window.open).toHaveBeenCalledTimes(1);

      // Concurrent GitHub popup attempt WHILE Google popup is open -> also rejected immediately!
      await expect(social.loginWithPopup("github")).rejects.toMatchObject({
        code: "interaction_in_progress",
      });
      expect(window.open).toHaveBeenCalledTimes(1);

      // 3. Closing Google popup resolves Google's promise cleanly and clears its interval timer
      googlePopup.closed = true;
      await vi.advanceTimersByTimeAsync(600);

      const googleResult = await googlePromise;
      expect(googleResult.success).toBe(false);
      expect(googleResult.error?.error).toBe("popup_closed");
      expect(vi.getTimerCount()).toBe(0);

      // 4. Popup-blocked exit path also releases the lock
      const blockedResult = await social.loginWithPopup("github");
      expect(blockedResult.success).toBe(false);
      expect(blockedResult.error?.error).toBe("popup_blocked");
      expect(vi.getTimerCount()).toBe(0);

      // 5. Subsequent popup login succeeds and cleans up via clearPending()
      const nextGithubPromise = social.loginWithPopup("github");
      await vi.advanceTimersByTimeAsync(50);
      expect(window.open).toHaveBeenCalledTimes(3);

      await social.clearPending();
      const cancelledResult = await nextGithubPromise;
      expect(cancelledResult.success).toBe(false);
      expect(cancelledResult.error?.code).toBe("invalid_state");
      expect(vi.getTimerCount()).toBe(0);
    });

    it("W-02: keeps interaction_in_progress lock active throughout async token exchange and state cleanup so a 2nd popup cannot start early or lose its stored state", async () => {
      vi.useRealTimers();

      let resolveGoogleExchange!: (value: { session: Session; user: User }) => void;
      const deferredGoogleExchange = new Promise<{ session: Session; user: User }>(
        (res) => {
          resolveGoogleExchange = res;
        },
      );

      mockExchangeToken
        .mockImplementationOnce(() => deferredGoogleExchange)
        .mockResolvedValueOnce({
          session: { id: "sess-github", expiresAt: Date.now() + 3600000 } as Session,
          user: { id: "user-github", email: "gh@example.com" } as User,
        });

      const googlePopup = { closed: false, close: vi.fn() };
      const githubPopup = { closed: false, close: vi.fn() };
      vi.mocked(window.open)
        .mockReturnValueOnce(googlePopup as unknown as Window)
        .mockReturnValueOnce(githubPopup as unknown as Window);

      // 1. Start Google popup login
      const googleLoginPromise = social.loginWithPopup("google");
      await new Promise((r) => setTimeout(r, 15));

      const googleState = await mockStorage.get("authrim:direct:social:state");
      expect(googleState).toBeTruthy();

      // 2. Receive Google callback -> popup window closes, token exchange starts and suspends
      window.dispatchEvent(
        new MessageEvent("message", {
          source: googlePopup as unknown as Window,
          origin: "http://localhost:3000",
          data: {
            type: "authrim:social:callback",
            state: googleState,
            code: "google-auth-code",
          },
        }),
      );
      await new Promise((r) => setTimeout(r, 15));
      expect(googlePopup.close).toHaveBeenCalledTimes(1);
      expect(mockExchangeToken).toHaveBeenCalledTimes(1);

      // 3 & 4. Attempt GitHub popup login WHILE Google token exchange is still awaiting -> MUST reject with interaction_in_progress!
      await expect(social.loginWithPopup("github")).rejects.toMatchObject({
        code: "interaction_in_progress",
      });
      expect(window.open).toHaveBeenCalledTimes(1);

      // 5. Complete Google token exchange
      resolveGoogleExchange({
        session: { id: "sess-google", expiresAt: Date.now() + 3600000 } as Session,
        user: { id: "user-google", email: "g@example.com" } as User,
      });
      const googleResult = await googleLoginPromise;
      expect(googleResult.success).toBe(true);
      expect(googleResult.user?.id).toBe("user-google");
      expect(await mockStorage.get("authrim:direct:social:state")).toBeNull();

      // 6 & 7. Now start GitHub popup login -> its stored state is preserved and callback succeeds!
      const githubLoginPromise = social.loginWithPopup("github");
      await new Promise((r) => setTimeout(r, 15));
      expect(window.open).toHaveBeenCalledTimes(2);

      const githubState = await mockStorage.get("authrim:direct:social:state");
      expect(githubState).toBeTruthy();

      window.dispatchEvent(
        new MessageEvent("message", {
          source: githubPopup as unknown as Window,
          origin: "http://localhost:3000",
          data: {
            type: "authrim:social:callback",
            state: githubState,
            code: "github-auth-code",
          },
        }),
      );

      const githubResult = await githubLoginPromise;
      expect(githubResult.success).toBe(true);
      expect(githubResult.user?.id).toBe("user-github");

      vi.useFakeTimers();
    });

    it("X-02: ignores duplicate popup callback postMessages (same-tick, mid-exchange, and null-source) so exchangeToken runs strictly once", async () => {
      vi.useRealTimers();

      let resolveExchange!: (value: { session: Session; user: User }) => void;
      const deferredExchange = new Promise<{ session: Session; user: User }>((res) => {
        resolveExchange = res;
      });
      mockExchangeToken.mockImplementation(() => deferredExchange);

      const googlePopup = { closed: false, close: vi.fn() };
      vi.mocked(window.open).mockReturnValueOnce(googlePopup as unknown as Window);

      const loginPromise = social.loginWithPopup("google");
      await new Promise((r) => setTimeout(r, 15));
      const state = await mockStorage.get("authrim:direct:social:state");

      const makeEvent = (source: Window | null) =>
        new MessageEvent("message", {
          source,
          origin: "http://localhost:3000",
          data: {
            type: "authrim:social:callback",
            state,
            code: "single-use-auth-code",
          },
        });

      // Same-tick duplicate deliveries
      window.dispatchEvent(makeEvent(googlePopup as unknown as Window));
      window.dispatchEvent(makeEvent(googlePopup as unknown as Window));
      await new Promise((r) => setTimeout(r, 15));

      // Mid-exchange duplicate deliveries (after popupWindow was closed/nulled)
      window.dispatchEvent(makeEvent(googlePopup as unknown as Window));
      window.dispatchEvent(makeEvent(null));
      await new Promise((r) => setTimeout(r, 15));

      expect(mockExchangeToken).toHaveBeenCalledTimes(1);

      resolveExchange({
        session: { id: "sess-1", expiresAt: Date.now() + 3600000 } as Session,
        user: { id: "user-1", email: "u@example.com" } as User,
      });
      const res = await loginPromise;
      expect(res.success).toBe(true);
      expect(mockExchangeToken).toHaveBeenCalledTimes(1);

      vi.useFakeTimers();
    });

    it("Y-04: releases popup lock and settles loginWithPopup Promise when storage.get or storage.remove throws during callback", async () => {
      vi.useRealTimers();

      const popup1 = { closed: false, close: vi.fn() };
      const popup2 = { closed: false, close: vi.fn() };
      vi.mocked(window.open)
        .mockReturnValueOnce(popup1 as unknown as Window)
        .mockReturnValueOnce(popup2 as unknown as Window);

      // 1. Start popup #1
      const firstPromise = social.loginWithPopup("google");
      await new Promise((r) => setTimeout(r, 15));
      const state1 = await mockStorage.get("authrim:direct:social:state");

      // Simulate storage.get throwing on CODE_VERIFIER read AND storage.remove throwing during cleanup
      const origGetImpl = vi.mocked(mockStorage.get).getMockImplementation()!;
      const origRemoveImpl = vi.mocked(mockStorage.remove).getMockImplementation()!;
      vi.mocked(mockStorage.get).mockImplementation(async (key: string) => {
        if (key.includes("code_verifier")) {
          throw new Error("Storage read failure on code_verifier");
        }
        return origGetImpl(key);
      });
      vi.mocked(mockStorage.remove).mockRejectedValue(
        new Error("Storage remove failure"),
      );

      window.dispatchEvent(
        new MessageEvent("message", {
          source: popup1 as unknown as Window,
          origin: "http://localhost:3000",
          data: {
            type: "authrim:social:callback",
            state: state1,
            code: "code-1",
          },
        }),
      );

      // First Promise MUST settle cleanly with an error instead of hanging!
      const failedRes = await firstPromise;
      expect(failedRes.success).toBe(false);
      expect(failedRes.error?.code).toBe("AR004006");

      // 2. Restore storage -> next loginWithPopup MUST NOT be blocked by interaction_in_progress!
      vi.mocked(mockStorage.get).mockImplementation(origGetImpl);
      vi.mocked(mockStorage.remove).mockImplementation(origRemoveImpl);

      const secondPromise = social.loginWithPopup("github");
      await new Promise((r) => setTimeout(r, 15));
      expect(window.open).toHaveBeenCalledTimes(2);
      const state2 = await mockStorage.get("authrim:direct:social:state");

      window.dispatchEvent(
        new MessageEvent("message", {
          source: popup2 as unknown as Window,
          origin: "http://localhost:3000",
          data: {
            type: "authrim:social:callback",
            state: state2,
            code: "code-2",
          },
        }),
      );

      const secondRes = await secondPromise;
      expect(secondRes.success).toBe(true);

      vi.useFakeTimers();
    });

    it("AB-01: settles pending loginWithPopup Promise and closes popup when destroy() is called", async () => {
      vi.useRealTimers();

      const popup = {
        closed: false,
        close: vi.fn(function (this: { closed: boolean }) {
          this.closed = true;
        }),
      };
      vi.mocked(window.open).mockReturnValueOnce(popup as unknown as Window);

      const pendingPromise = social.loginWithPopup("google");
      await vi.waitFor(() => {
        expect(window.open).toHaveBeenCalledTimes(1);
      });

      social.destroy();

      expect(popup.close).toHaveBeenCalledTimes(1);
      const result = await pendingPromise;
      expect(result.success).toBe(false);
      expect(result.error?.code).toBe("AR004006");
      expect(result.error?.error).toBe("invalid_state");

      vi.useFakeTimers();
    });
  });
});
