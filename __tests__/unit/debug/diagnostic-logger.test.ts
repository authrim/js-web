import { afterEach, describe, expect, it, vi } from 'vitest';
import { DiagnosticLogger } from '../../../src/debug/diagnostic-logger.js';

describe('DiagnosticLogger', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('does not send browser client secrets in diagnostic payloads', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      statusText: 'OK',
    });
    vi.stubGlobal('fetch', fetchMock);

    const logger = new DiagnosticLogger({
      enabled: true,
      sendToServer: true,
      serverUrl: 'https://logs.example.com',
      clientId: 'public-client',
      clientSecret: 'must-not-leave-browser',
      batchSize: 50,
    });

    logger.logAuthDecision({
      decision: 'allow',
      reason: 'test',
      flow: 'unit',
    });
    await logger.flush();

    const [, init] = fetchMock.mock.calls[0];
    const body = JSON.parse(String(init.body));
    expect(body.client_id).toBe('public-client');
    expect(body).not.toHaveProperty('client_secret');
    expect(JSON.stringify(body)).not.toContain('must-not-leave-browser');
  });
});
