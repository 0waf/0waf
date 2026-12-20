import { Link } from 'react-router-dom';
import { toProblem } from '../../api/client';
import { InlineNote } from '../ui';
import { ResourceProblem } from '../ResourceProblem';

/** Shared action/status guidance for certificate operation problems. */
export type CertificateProblemAction = 'import' | 'rotate' | 'rematerialize' | 'delete';

interface CertificateProblemGuidance {
  message: string;
  tone: 'warn' | 'danger';
  sitesLink?: boolean;
  reloadDetail?: boolean;
}

const CERTIFICATE_PROBLEM_GUIDANCE: Record<
  CertificateProblemAction,
  Partial<Record<number, CertificateProblemGuidance>>
> = {
  import: {
    400: {
      message: '证书或私钥校验未通过，请检查 PEM 内容与名称格式后重试。',
      tone: 'danger',
    },
    409: {
      message: '证书名称已存在，请更换名称后重试。',
      tone: 'warn',
    },
    413: {
      message: '提交内容过大，请检查证书与私钥内容。',
      tone: 'danger',
    },
    503: {
      message: '证书服务暂时不可用，请稍后重试或联系管理员。',
      tone: 'danger',
    },
  },
  rotate: {
    400: {
      message: '新证书或私钥校验未通过，现有证书未被修改。',
      tone: 'danger',
    },
    404: {
      message: '证书不存在，可能已被删除；已刷新证书列表。',
      tone: 'danger',
    },
    409: {
      message: '证书文件存在冲突或已被其他操作修改，现有证书未被替换。',
      tone: 'warn',
    },
    412: {
      message: '证书信息已更新，已重新加载最新内容，请确认后重试。',
      tone: 'warn',
      reloadDetail: true,
    },
    413: {
      message: '提交内容过大，请检查证书与私钥内容。',
      tone: 'danger',
    },
    503: {
      message: '证书服务暂时不可用，现有证书未被修改。',
      tone: 'danger',
    },
  },
  rematerialize: {
    404: {
      message: '证书不存在，可能已被删除；已刷新证书列表。',
      tone: 'danger',
    },
    409: {
      message: '证书文件存在冲突，未覆盖现有文件；请核对证书状态后重试。',
      tone: 'warn',
    },
    412: {
      message: '证书信息已更新，已重新加载最新内容，请确认后重试。',
      tone: 'warn',
      reloadDetail: true,
    },
    503: {
      message: '证书服务暂时不可用，请稍后重试。',
      tone: 'danger',
    },
  },
  delete: {
    404: {
      message: '证书不存在，可能已被删除；已刷新证书列表。',
      tone: 'danger',
    },
    409: {
      message: '证书仍被 HTTPS 站点引用，请先调整站点配置后再删除。',
      tone: 'warn',
      sitesLink: true,
    },
    412: {
      message: '证书信息已更新，已重新加载最新内容，请确认后重试。',
      tone: 'warn',
      reloadDetail: true,
    },
    503: {
      message: '证书服务暂时不可用，请稍后重试。',
      tone: 'danger',
    },
  },
};

export function CertificateProblem({
  action,
  error,
  onReloadDetail,
}: {
  action: CertificateProblemAction;
  error: unknown;
  onReloadDetail?: () => void;
}) {
  const problem = toProblem(error);
  const guidance = CERTIFICATE_PROBLEM_GUIDANCE[action][problem.status];
  const reloadDetail = guidance?.reloadDetail ? onReloadDetail : undefined;
  return (
    <div className="stack gap-10">
      {guidance && (
        <InlineNote tone={guidance.tone}>
          {guidance.sitesLink ? (
            <>
              <span>{guidance.message}</span>{' '}
              <Link to="/sites">前往防护站点</Link>
            </>
          ) : (
            guidance.message
          )}
        </InlineNote>
      )}
      <ResourceProblem
        error={error}
        onReload={reloadDetail}
        reloadLabel="重新加载详情"
      />
    </div>
  );
}
