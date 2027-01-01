import { describe, expect, it, vi } from 'vitest';
import { createHttpClient } from './client';

describe('event feedback API', () => {
  it('sends preview email and confirmed submission with digest and CSRF', async () => {
    const requests: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      requests.push({ url: String(input), init: init ?? {} });
      if (String(input).endsWith('/feedback/preview')) {
        return new Response(JSON.stringify({
          payload: {
            schema_version: 1,
            waf_version: '0.1.14-phase0',
            action: 'block',
            request: { method: 'GET', path: '/search' },
            body: {},
          },
          preview_digest: 'a'.repeat(64),
          destination: '0waf.seclover.com',
          host_removed: true,
        }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({
        id: 'fb_12345678-1234-7123-8123-123456789abc',
        received_at: '2027-01-01T10:01:00Z',
      }), {
        status: 201,
        headers: { 'content-type': 'application/json' },
      });
    });
    const client = createHttpClient({ fetchImpl });
    client.setCsrfToken('feedback-csrf');

    const preview = await client.previewEventFeedback(
      'site/01',
      'evt/01',
      ' security@example.com ',
    );
    expect(preview.destination).toBe('0waf.seclover.com');
    await client.submitEventFeedback('site/01', 'evt/01', {
      email: 'security@example.com',
      previewDigest: preview.preview_digest,
      idempotencyKey: 'feedback-idem-00000001',
      confirmed: true,
    });

    expect(requests.map((request) => new URL(request.url, 'http://localhost').pathname))
      .toEqual([
        '/api/v1/sites/site%2F01/events/evt%2F01/feedback/preview',
        '/api/v1/sites/site%2F01/events/evt%2F01/feedback',
      ]);
    expect(JSON.parse(String(requests[0].init.body))).toEqual({
      email: 'security@example.com',
    });
    expect(JSON.parse(String(requests[1].init.body))).toEqual({
      email: 'security@example.com',
      preview_digest: 'a'.repeat(64),
      idempotency_key: 'feedback-idem-00000001',
      confirmed: true,
    });
    for (const request of requests) {
      expect(new Headers(request.init.headers).get('x-csrf-token')).toBe('feedback-csrf');
      expect(request.init.method).toBe('POST');
    }
  });
});
