import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { ShieldAlert } from 'lucide-react';

export function EmptyRulesBanner({
  action,
}: {
  action?: ReactNode;
} = {}) {
  return (
    <div className="rule-empty-banner" role="status" aria-label="尚未加载漏洞规则">
      <div className="rule-empty-icon" aria-hidden="true">
        <ShieldAlert size={19} />
      </div>
      <div>
        <strong>尚未加载漏洞规则</strong>
        <p>当前漏洞规则目录为空，通用检测仍可使用。请配置在线规则源并立即检查，或上传离线 JSON 规则包。</p>
      </div>
      {action !== undefined ? action : (
        <Link className="button small" to="/rule-feed">前往规则更新</Link>
      )}
    </div>
  );
}
