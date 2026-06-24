import { describe, expect, it } from 'vitest';
import { cleanCallbackUrl } from '../../../src/auth/callback-detector.js';

describe('callback-detector', () => {
  describe('cleanCallbackUrl', () => {
    it('removes OAuth token parameters from URL fragments', () => {
      const cleaned = cleanCallbackUrl(
        'https://app.example.com/callback#access_token=access-secret&id_token=id-secret&token_type=Bearer&expires_in=3600&state=state-123&tab=profile',
      );

      expect(cleaned).toBe('https://app.example.com/callback#tab=profile');
    });
  });
});
