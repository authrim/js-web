import { afterEach, describe, expect, it, vi } from 'vitest';
import { handlePopupCallback } from '../../../src/auth/callback-helpers.js';
import { encodeWindowName } from '../../../src/auth/window-name.js';

describe('callback helpers', () => {
  const originalWindowName = window.name;
  const originalWindowClose = window.close;

  afterEach(() => {
    window.name = originalWindowName;
    window.history.pushState({}, '', '/');
    Object.defineProperty(window, 'opener', {
      configurable: true,
      value: null,
    });
    Object.defineProperty(window, 'close', {
      configurable: true,
      value: originalWindowClose,
    });
    vi.restoreAllMocks();
  });

  describe('handlePopupCallback', () => {
    it('posts the callback URL to a verified same-origin opener', () => {
      const postMessage = vi.fn();
      const close = vi.fn();

      window.name = encodeWindowName(
        'popup',
        'attempt-123',
        window.location.origin,
      );
      window.history.pushState(
        {},
        '',
        '/popup-callback?code=test-code&state=test-state',
      );
      Object.defineProperty(window, 'opener', {
        configurable: true,
        value: {
          location: { origin: window.location.origin },
          postMessage,
        },
      });
      Object.defineProperty(window, 'close', {
        configurable: true,
        value: close,
      });

      handlePopupCallback();

      expect(postMessage).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'authrim:popup-callback',
          url: window.location.href,
          attemptId: 'attempt-123',
        }),
        window.location.origin,
      );
      expect(window.name).toBe('');
      expect(close).toHaveBeenCalled();
    });

    it('rejects attacker-controlled parentOrigin values from window.name', () => {
      const postMessage = vi.fn();
      const close = vi.fn();

      window.name = encodeWindowName(
        'popup',
        'attacker-attempt',
        'https://evil.example',
      );
      window.history.pushState(
        {},
        '',
        '/popup-callback?code=victim-code&state=attacker-state',
      );
      Object.defineProperty(window, 'opener', {
        configurable: true,
        value: {
          get location() {
            throw new DOMException(
              'Blocked cross-origin opener',
              'SecurityError',
            );
          },
          postMessage,
        },
      });
      Object.defineProperty(window, 'close', {
        configurable: true,
        value: close,
      });
      vi.spyOn(console, 'error').mockImplementation(() => {});

      handlePopupCallback();

      expect(postMessage).not.toHaveBeenCalled();
      expect(window.name).toBe('');
      expect(close).toHaveBeenCalled();
    });

    it('fails closed when opener origin cannot be verified', () => {
      const postMessage = vi.fn();
      const close = vi.fn();

      window.name = encodeWindowName(
        'popup',
        'attempt-123',
        window.location.origin,
      );
      Object.defineProperty(window, 'opener', {
        configurable: true,
        value: {
          get location() {
            throw new DOMException(
              'Blocked cross-origin opener',
              'SecurityError',
            );
          },
          postMessage,
        },
      });
      Object.defineProperty(window, 'close', {
        configurable: true,
        value: close,
      });
      vi.spyOn(console, 'error').mockImplementation(() => {});

      handlePopupCallback();

      expect(postMessage).not.toHaveBeenCalled();
      expect(window.name).toBe('');
      expect(close).toHaveBeenCalled();
    });
  });
});
