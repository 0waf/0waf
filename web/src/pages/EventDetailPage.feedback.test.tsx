import { beforeEach, describe, expect, it } from 'vitest';
import { fireEvent, screen, within } from '@testing-library/react';
import type { EventFeedbackPreview } from '../api/types';
import {
  event,
  fetchMock,
  installFetch,
  renderDetail,
} from './EventDetailPage.testUtils';
import { jsonResponse as json, problemResponse } from '../test/http';

const preview: EventFeedbackPreview = {
  payload: {
    schema_version: 1,
    waf_version: '0.1.14-phase0',
    pack_id: 'sha256:pack123',
    rule_set: 'common',
    event_type: 'attack',
    action: 'block',
    would_block: true,
    status: 403,
    stage: 'waf_common',
    rule_id: 'semantic.sqli.union_select',
    family: 'sqli',
    field: 'query_pair',
    confidence: 'high',
    decode_path: ['url', 'html'],
    field_offset: 12,
    hits: [{
      rule_id: 'semantic.sqli.union_select',
      family: 'sqli',
      confidence: 'high',
      field: 'query_pair',
      stage: 'waf_common',
      decode_path: ['url', 'html'],
      offset: 12,
      matched_text: "' UNION SELECT password=[REDACTED] --",
    }],
    request: {
      method: 'POST',
      path: '/api/login',
      query: 'q=[REDACTED]',
      body_excerpt: 'password=[REDACTED]&q=keep',
      body_bytes: 321,
      body_truncated: true,
    },
    body: {
      mode: 'buffer',
      window_bytes: 8192,
      overlap_bytes: 1024,
    },
    contact_email: 'security@example.com',
  },
  preview_digest: 'a'.repeat(64),
  destination: '0waf.seclover.com',
  host_removed: true,
};

beforeEach(() => {
  fetchMock.mockReset();
});

describe('event detail false-positive feedback', () => {
  it('warns, shows the exact Host-free preview, confirms, and submits with CSRF', async () => {
    const previewBodies: Array<Record<string, unknown>> = [];
    const submitBodies: Array<Record<string, unknown>> = [];
    installFetch({
      event,
      feedbackPreview: (init) => {
        previewBodies.push(JSON.parse(String(init.body)));
        return json(preview);
      },
      feedbackSubmit: (init) => {
        submitBodies.push(JSON.parse(String(init.body)));
        return json({
          id: 'fb_12345678-1234-7123-8123-123456789abc',
          received_at: '2027-01-01T10:01:00Z',
        }, 201);
      },
    });
    renderDetail();

    const panel = (await screen.findByRole('heading', { name: '误报反馈' }))
      .closest('section') as HTMLElement;
    expect(panel).toHaveTextContent('不要提交敏感信息');
    expect(panel).toHaveTextContent('0waf.seclover.com');
    expect(panel).toHaveTextContent('管理员删除前保留');
    expect(panel).toHaveTextContent('Host 不会发送');

    fireEvent.change(within(panel).getByLabelText('联系邮箱（可选）'), {
      target: { value: 'security@example.com' },
    });
    fireEvent.click(within(panel).getByRole('button', { name: '预览并提交' }));

    const dialog = await screen.findByRole('dialog', {
      name: '误报反馈提交预览',
    });
    expect(within(dialog).getByText('已移除')).toBeInTheDocument();
    expect(within(dialog).getAllByText('0waf.seclover.com').length).toBeGreaterThan(0);
    expect(within(dialog).getByText('security@example.com')).toBeInTheDocument();
    expect(within(dialog).getByText("' UNION SELECT password=[REDACTED] --"))
      .toBeInTheDocument();
    expect(within(dialog).getByText('/api/login')).toBeInTheDocument();
    const jsonPreview = dialog.querySelector('.feedback-preview-json');
    expect(jsonPreview?.textContent).toContain('"contact_email": "security@example.com"');
    expect(jsonPreview?.textContent).not.toContain('shop.example');
    expect(jsonPreview?.textContent).not.toContain('203.0.113.9');
    expect(dialog).not.toHaveTextContent('shop.example');

    const submit = within(dialog).getByRole('button', { name: '确认提交反馈' });
    expect(submit).toBeDisabled();
    fireEvent.click(within(dialog).getByRole('checkbox'));
    expect(submit).toBeEnabled();
    fireEvent.click(submit);
    expect(await screen.findByText('误报反馈已提交')).toBeInTheDocument();
    expect(screen.getByText('fb_12345678-1234-7123-8123-123456789abc'))
      .toBeInTheDocument();

    expect(previewBodies).toEqual([{ email: 'security@example.com' }]);
    expect(submitBodies).toHaveLength(1);
    expect(submitBodies[0]).toMatchObject({
      email: 'security@example.com',
      preview_digest: 'a'.repeat(64),
      confirmed: true,
    });
    expect(String(submitBodies[0].idempotency_key)).toMatch(
      /^[A-Za-z0-9._:-]{16,128}$/,
    );
    for (const [input, init] of fetchMock.mock.calls) {
      const url = new URL(String(input), 'http://localhost');
      if (!url.pathname.endsWith('/feedback') && !url.pathname.endsWith('/feedback/preview')) {
        continue;
      }
      expect((init as RequestInit).method).toBe('POST');
      expect(new Headers((init as RequestInit).headers).get('x-csrf-token'))
        .toBe('csrf_exception_draft');
    }
  });

  it('shows rate-limit feedback and leaves the preview open for a later retry', async () => {
    installFetch({
      event,
      feedbackPreview: () => json(preview),
      feedbackSubmit: () => problemResponse(
        429,
        'too many requests',
        'feedback rate limit exceeded',
        { headers: { 'retry-after': '17' } },
      ),
    });
    renderDetail();
    const panel = (await screen.findByRole('heading', { name: '误报反馈' }))
      .closest('section') as HTMLElement;
    fireEvent.click(within(panel).getByRole('button', { name: '预览并提交' }));
    const dialog = await screen.findByRole('dialog');
    fireEvent.click(within(dialog).getByRole('checkbox'));
    fireEvent.click(within(dialog).getByRole('button', { name: '确认提交反馈' }));
    expect(await within(dialog).findByText('提交过于频繁')).toBeInTheDocument();
    expect(within(dialog).getByText(/17 秒后重试/)).toBeInTheDocument();
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });
});
