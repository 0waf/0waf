import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { CertificateProblem, type CertificateProblemAction } from './CertificateProblem';

const GUIDANCE: Array<{
  action: CertificateProblemAction;
  status: number;
  message: string;
  tone: 'warn' | 'danger';
  sitesLink?: boolean;
  reloadDetail?: boolean;
}> = [
  {
    action: 'import',
    status: 400,
    message: '证书或私钥校验未通过，请检查 PEM 内容与名称格式后重试。',
    tone: 'danger',
  },
  {
    action: 'import',
    status: 409,
    message: '证书名称已存在，请更换名称后重试。',
    tone: 'warn',
  },
  {
    action: 'import',
    status: 413,
    message: '提交内容过大，请检查证书与私钥内容。',
    tone: 'danger',
  },
  {
    action: 'import',
    status: 503,
    message: '证书服务暂时不可用，请稍后重试或联系管理员。',
    tone: 'danger',
  },
  {
    action: 'rotate',
    status: 400,
    message: '新证书或私钥校验未通过，现有证书未被修改。',
    tone: 'danger',
  },
  {
    action: 'rotate',
    status: 404,
    message: '证书不存在，可能已被删除；已刷新证书列表。',
    tone: 'danger',
  },
  {
    action: 'rotate',
    status: 409,
    message: '证书文件存在冲突或已被其他操作修改，现有证书未被替换。',
    tone: 'warn',
  },
  {
    action: 'rotate',
    status: 412,
    message: '证书信息已更新，已重新加载最新内容，请确认后重试。',
    tone: 'warn',
    reloadDetail: true,
  },
  {
    action: 'rotate',
    status: 413,
    message: '提交内容过大，请检查证书与私钥内容。',
    tone: 'danger',
  },
  {
    action: 'rotate',
    status: 503,
    message: '证书服务暂时不可用，现有证书未被修改。',
    tone: 'danger',
  },
  {
    action: 'rematerialize',
    status: 404,
    message: '证书不存在，可能已被删除；已刷新证书列表。',
    tone: 'danger',
  },
  {
    action: 'rematerialize',
    status: 409,
    message: '证书文件存在冲突，未覆盖现有文件；请核对证书状态后重试。',
    tone: 'warn',
  },
  {
    action: 'rematerialize',
    status: 412,
    message: '证书信息已更新，已重新加载最新内容，请确认后重试。',
    tone: 'warn',
    reloadDetail: true,
  },
  {
    action: 'rematerialize',
    status: 503,
    message: '证书服务暂时不可用，请稍后重试。',
    tone: 'danger',
  },
  {
    action: 'delete',
    status: 404,
    message: '证书不存在，可能已被删除；已刷新证书列表。',
    tone: 'danger',
  },
  {
    action: 'delete',
    status: 409,
    message: '证书仍被 HTTPS 站点引用，请先调整站点配置后再删除。',
    tone: 'warn',
    sitesLink: true,
  },
  {
    action: 'delete',
    status: 412,
    message: '证书信息已更新，已重新加载最新内容，请确认后重试。',
    tone: 'warn',
    reloadDetail: true,
  },
  {
    action: 'delete',
    status: 503,
    message: '证书服务暂时不可用，请稍后重试。',
    tone: 'danger',
  },
];

function renderProblem(
  action: CertificateProblemAction,
  status: number,
  onReloadDetail?: () => void,
) {
  return render(
    <MemoryRouter>
      <CertificateProblem
        action={action}
        error={{
          type: 'about:blank',
          title: 'Request failed',
          status,
          detail: 'raw detail',
        }}
        onReloadDetail={onReloadDetail}
      />
    </MemoryRouter>,
  );
}

describe('CertificateProblem', () => {
  it.each(GUIDANCE)(
    'renders $action guidance for status $status',
    ({ action, status, message, tone, sitesLink, reloadDetail }) => {
      const onReloadDetail = vi.fn();
      const { container } = renderProblem(action, status, onReloadDetail);

      expect(screen.getByText(message)).toBeInTheDocument();
      expect(container.querySelector('.inline-note')).toHaveClass(`note-${tone}`);

      if (sitesLink) {
        expect(screen.getByRole('link', { name: '前往防护站点' })).toHaveAttribute('href', '/sites');
      } else {
        expect(screen.queryByRole('link')).not.toBeInTheDocument();
      }

      const reloadButton = screen.queryByRole('button', { name: '重新加载详情' });
      if (reloadDetail) {
        expect(reloadButton).toBeInTheDocument();
        fireEvent.click(reloadButton as HTMLElement);
        expect(onReloadDetail).toHaveBeenCalledTimes(1);
      } else {
        expect(reloadButton).not.toBeInTheDocument();
        expect(onReloadDetail).not.toHaveBeenCalled();
      }
    },
  );

  it('does not offer detail reload or guidance for unmapped import statuses', () => {
    const onReloadDetail = vi.fn();
    renderProblem('import', 412, onReloadDetail);

    expect(screen.queryByText('证书信息已更新，已重新加载最新内容，请确认后重试。'))
      .not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '重新加载详情' })).not.toBeInTheDocument();
    expect(onReloadDetail).not.toHaveBeenCalled();
  });
});
