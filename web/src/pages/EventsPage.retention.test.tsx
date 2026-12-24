import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import type { EventRetentionResponse } from '../api/types';
import { jsonResponse as json, problemResponse } from '../test/http';
import { fetchMock, installFetch, renderEvents } from './EventsPage.testUtils';

beforeEach(() => {
  fetchMock.mockReset();
});

const baseline: EventRetentionResponse = {
  config: { retention_days: 30, archive_retention_days: 180 },
  source: 'config',
  has_override: false,
  baseline: { retention_days: 30, archive_retention_days: 180 },
  runtime: {
    available: true,
    retention_days: 30,
    archive_retention_days: 180,
  },
};

describe('attack log retention settings', () => {
  it('loads, validates, saves, and resets retention days with CSRF', async () => {
    let putBody: Record<string, unknown> | null = null;
    let deleteCalls = 0;
    installFetch({
      retention: () => json(baseline),
      retentionUpdate: (init) => {
        putBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        const body = putBody as { retention_days: number; archive_retention_days: number };
        return json({
          config: body,
          source: 'override',
          has_override: true,
          updated_at: '2026-12-22T12:00:00Z',
          baseline: baseline.baseline,
          runtime: {
            available: true,
            retention_days: body.retention_days,
            archive_retention_days: body.archive_retention_days,
          },
        } satisfies EventRetentionResponse);
      },
      retentionReset: () => {
        deleteCalls += 1;
        return json(baseline);
      },
    });

    renderEvents();
    await screen.findByRole('region', { name: '事件列表表格' });
    fireEvent.click(screen.getByRole('tab', { name: '保留设置' }));

    const retentionInput = await screen.findByLabelText('事件库保留天数') as HTMLInputElement;
    const archiveInput = screen.getByLabelText('归档保留天数') as HTMLInputElement;
    expect(retentionInput.value).toBe('30');
    expect(archiveInput.value).toBe('180');
    const sourceRow = () => screen.getByText('配置来源').closest('.kv-row') as HTMLElement;
    expect(sourceRow()).toHaveTextContent('配置文件默认');
    expect(screen.getByRole('button', { name: /保存保留设置/ })).toBeDisabled();
    expect(screen.getByRole('button', { name: /恢复默认/ })).toBeDisabled();

    fireEvent.change(retentionInput, { target: { value: '3651' } });
    fireEvent.click(screen.getByRole('button', { name: /保存保留设置/ }));
    expect(
      await screen.findByText(/必须为 0-3650 之间的整数/),
    ).toBeInTheDocument();
    expect(putBody).toBeNull();

    fireEvent.change(retentionInput, { target: { value: '7' } });
    fireEvent.change(archiveInput, { target: { value: '14' } });
    fireEvent.click(screen.getByRole('button', { name: /保存保留设置/ }));

    await waitFor(() => {
      expect(putBody).toEqual({
        retention_days: 7,
        archive_retention_days: 14,
      });
    });
    expect(await screen.findAllByText('控制台覆盖')).not.toHaveLength(0);
    expect(sourceRow()).toHaveTextContent('控制台覆盖');
    expect(screen.getAllByText(/事件库 7 天/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/归档 14 天/).length).toBeGreaterThan(0);
    expect(await screen.findByText('攻击日志保留设置已保存并应用')).toBeInTheDocument();

    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    fireEvent.click(screen.getByRole('button', { name: /恢复默认/ }));
    await waitFor(() => expect(deleteCalls).toBe(1));
    expect(sourceRow()).toHaveTextContent('配置文件默认');
    expect(screen.getAllByText(/事件库 30 天/).length).toBeGreaterThan(0);
    expect(confirmSpy).toHaveBeenCalled();
    confirmSpy.mockRestore();
  });

  it('shows a clear form error when saving is rejected', async () => {
    installFetch({
      retention: () => json(baseline),
      retentionUpdate: () => problemResponse(
        422,
        '无法应用攻击日志保留设置',
        'retention rejected',
      ),
    });

    renderEvents();
    await screen.findByRole('region', { name: '事件列表表格' });
    fireEvent.click(screen.getByRole('tab', { name: '保留设置' }));
    await screen.findByLabelText('事件库保留天数');
    fireEvent.change(screen.getByLabelText('事件库保留天数'), {
      target: { value: '7' },
    });
    fireEvent.click(screen.getByRole('button', { name: /保存保留设置/ }));

    expect(await screen.findByText('保存攻击日志保留设置失败')).toBeInTheDocument();
    expect(screen.getByText(/retention rejected/)).toBeInTheDocument();
    expect(screen.queryByText('控制台覆盖')).not.toBeInTheDocument();
  });
});
