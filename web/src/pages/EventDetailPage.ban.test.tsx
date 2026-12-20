import { beforeEach, describe, expect, it } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import type { BanRule } from '../api/types';
import { jsonResponse as json } from '../test/http';
import {
  event,
  fetchMock,
  installFetch,
  problemResponse,
  renderDetail,
} from './EventDetailPage.testUtils';

beforeEach(() => {
  fetchMock.mockReset();
});

function createdBan(overrides: Partial<BanRule> = {}): BanRule {
  return {
    id: 'ban_event_1',
    scope: 'site',
    site_id: 'site_1',
    cidr: '203.0.113.9',
    note: 'event ban',
    enabled: true,
    expires_at: '2026-12-16T10:03:00Z',
    created_at: '2026-12-15T10:03:00Z',
    updated_at: '2026-12-15T10:03:00Z',
    ...overrides,
  };
}

describe('event detail ban source IP', () => {
  it('posts the event client IP with default site scope and links to the bans page', async () => {
    let postInit: RequestInit | null = null;
    installFetch({
      event,
      ban: (init) => {
        postInit = init;
        return json(createdBan(), 201, { ETag: '"ban-event-etag"' });
      },
    });

    renderDetail();
    const panel = (await screen.findByRole('heading', { name: '封禁来源 IP' }))
      .closest('section') as HTMLElement;
    expect(panel).toHaveTextContent('可封禁');
    expect(panel).toHaveTextContent('203.0.113.9');
    await waitFor(() => expect(panel).toHaveTextContent('shop.example'));
    expect(within(panel).getByLabelText('作用域')).toHaveValue('site');
    expect(within(panel).getByLabelText('封禁时长')).toHaveValue('86400');

    fireEvent.click(within(panel).getByRole('button', { name: /封禁来源 IP/ }));

    expect(await screen.findByText('已封禁 203.0.113.9')).toBeInTheDocument();
    expect(within(panel).getByRole('link', { name: '查看封禁列表' }))
      .toHaveAttribute('href', '/bans');
    await waitFor(() => expect(postInit).not.toBeNull());
    const postCall = fetchMock.mock.calls.find(
      ([input, init]) => String(input).endsWith('/events/evt_newest/ban')
        && ((init as RequestInit | undefined)?.method ?? 'GET') === 'POST',
    );
    expect(postCall).toBeDefined();
    const init = postCall![1] as RequestInit;
    expect(new Headers(init.headers).get('content-type')).toBe('application/json');
    expect(new Headers(init.headers).get('x-csrf-token')).toBe('csrf_exception_draft');
    const body = JSON.parse(String(init.body)) as Record<string, unknown>;
    expect(body).toMatchObject({ scope: 'site', site_id: 'site_1', note: '' });
    expect(typeof body.expires_at).toBe('string');
    expect(Number.isNaN(Date.parse(String(body.expires_at)))).toBe(false);
    expect(body).not.toHaveProperty('cidr');
  });

  it('supports global scope, permanent bans, and a note', async () => {
    let body: Record<string, unknown> | null = null;
    installFetch({
      event,
      ban: (init) => {
        body = JSON.parse(String(init.body)) as Record<string, unknown>;
        return json(createdBan({ scope: 'global', site_id: undefined, expires_at: null }), 201);
      },
    });

    renderDetail();
    const panel = (await screen.findByRole('heading', { name: '封禁来源 IP' }))
      .closest('section') as HTMLElement;
    fireEvent.change(within(panel).getByLabelText('作用域'), { target: { value: 'global' } });
    fireEvent.change(within(panel).getByLabelText('封禁时长'), { target: { value: 'permanent' } });
    fireEvent.change(within(panel).getByLabelText('备注'), { target: { value: 'manual from event' } });
    fireEvent.click(within(panel).getByRole('button', { name: /封禁来源 IP/ }));

    expect(await screen.findByText('已封禁 203.0.113.9')).toBeInTheDocument();
    expect(body).toMatchObject({
      scope: 'global',
      note: 'manual from event',
      expires_at: null,
    });
    expect(body).not.toHaveProperty('site_id');
  });

  it('disables the action when the event has no trusted client IP', async () => {
    installFetch({ event: { ...event, trusted_client_ip: '' } });
    renderDetail();

    const panel = (await screen.findByRole('heading', { name: '封禁来源 IP' }))
      .closest('section') as HTMLElement;
    expect(panel).toHaveTextContent('无 IP');
    expect(panel).toHaveTextContent('该事件没有可信客户端 IP，无法创建封禁。');
    expect(within(panel).queryByRole('button', { name: /封禁来源 IP/ })).not.toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some(([input]) => String(input).endsWith('/ban')),
    ).toBe(false);
  });

  it('shows a friendly error and no success state when the API rejects the ban', async () => {
    installFetch({
      event,
      ban: () => problemResponse(
        409,
        'Conflict',
        'duplicate ban rule for 203.0.113.9',
      ),
    });
    renderDetail();
    const panel = (await screen.findByRole('heading', { name: '封禁来源 IP' }))
      .closest('section') as HTMLElement;
    fireEvent.click(within(panel).getByRole('button', { name: /封禁来源 IP/ }));

    const alert = await within(panel).findByRole('alert');
    expect(alert.textContent?.trim()).not.toBe('');
    expect(panel).not.toHaveTextContent('已封禁 203.0.113.9');
    expect(panel).not.toHaveTextContent('duplicate ban rule');
  });
});
