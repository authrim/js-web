import { describe, expect, it, vi } from 'vitest';
import { TenantDiscoveryClient } from '../../src/tenant-discovery.js';
import type { BrowserHttpClient } from '../../src/providers/http.js';

function createHttp(data: unknown): BrowserHttpClient {
  return {
    fetch: vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      data,
    }),
  } as unknown as BrowserHttpClient;
}

describe('TenantDiscoveryClient', () => {
  it('rejects non-HTTP login URLs from discovery results', async () => {
    const client = new TenantDiscoveryClient({
      baseUrl: 'https://auth.example.com',
      http: createHttp({
        result: 'resolved',
        candidate: {
          tenant_id: 'tenant-123',
          login_url: 'javascript:alert(1)',
        },
      }),
    });

    await expect(client.discover({ email: 'user@example.com' })).rejects.toThrow(
      'Invalid tenant discovery login URL',
    );
  });

  it('rejects cross-origin login URLs unless explicitly trusted', async () => {
    const client = new TenantDiscoveryClient({
      baseUrl: 'https://auth.example.com',
      http: createHttp({
        result: 'resolved',
        candidate: {
          tenant_id: 'tenant-123',
          login_url: 'https://evil.example/login',
        },
      }),
    });

    await expect(client.discover({ email: 'user@example.com' })).rejects.toThrow(
      'untrusted origin',
    );
  });

  it('accepts explicitly trusted cross-origin login URLs', async () => {
    const client = new TenantDiscoveryClient({
      baseUrl: 'https://auth.example.com',
      trustedLoginOrigins: ['https://login.example.com'],
      http: createHttp({
        result: 'resolved',
        candidate: {
          tenant_id: 'tenant-123',
          login_url: 'https://login.example.com/start',
        },
      }),
    });

    const result = await client.discover({ email: 'user@example.com' });

    expect(result.status).toBe('resolved');
    if (result.status === 'resolved') {
      expect(result.tenant.loginUrl).toBe('https://login.example.com/start');
      expect(result.tenant.issuer).toBe('https://login.example.com');
    }
  });
});
