import { afterEach, describe, expect, it, vi } from 'vitest';
import { fetchClientConfig } from '../../../src/utils/client-config.js';

describe('fetchClientConfig', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('omits browser credentials when fetching public client config', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: () =>
        Promise.resolve({
          client_id: 'public-client',
        }),
    });
    vi.stubGlobal('fetch', fetchMock);

    await fetchClientConfig('https://auth.example.com', 'public-client');

    expect(fetchMock).toHaveBeenCalledWith(
      'https://auth.example.com/clients/public-client/config',
      expect.objectContaining({
        credentials: 'omit',
      }),
    );
  });
});
