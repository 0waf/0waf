import { NginxConfigPreview } from './NginxConfigPreview';
import { RefreshCw } from 'lucide-react';
import { toProblem } from '../api/client';
import { useApiClient } from '../api/context';
import { useAsyncData } from '../hooks/useAsyncData';
import type { SiteNginxConfig } from '../api/types';
import type {
  SiteConfigForm,
  SiteConfigValidation,
} from '../lib/siteConfig';
import { Field, InlineNote, LoadingBlock, fieldClass } from './ui';

export function SiteAdvancedPanel({
  siteId,
  activeRevision,
  form,
  validation,
  dirty,
  disabled,
  onCustomConfigChange,
}: {
  siteId?: string;
  activeRevision: number;
  form: SiteConfigForm;
  validation: SiteConfigValidation;
  dirty: boolean;
  disabled: boolean;
  onCustomConfigChange: (value: string) => void;
}) {
  const client = useApiClient();
  const {
    data: configData,
    error,
    loading,
    reload,
  } = useAsyncData<SiteNginxConfig | null>(
    siteId ? `${siteId}:${activeRevision}` : 'site-nginx-config:none',
    () => (siteId ? client.getSiteNginxConfig(siteId) : Promise.resolve(null)),
  );
  const config = configData ?? null;
  const problem = error ? toProblem(error) : null;

  return (
    <div className="stack gap-16">
      <section className="stack gap-10" role="region" aria-label="自定义配置">
        <div>
          <div className="form-section-title">自定义配置</div>
          <span className="micro muted">
            系统生成的站点配置保持只读；这里填写的指令会追加到站点 server 块内。
          </span>
        </div>
        <Field
          label="附加 NGINX 配置"
          htmlFor="site-custom-config"
          error={validation.customConfigError}
          hint="支持 NGINX 指令和块级配置，花括号与引号必须成对匹配。保存并生效时会经过 nginx -t 校验；失败会自动恢复上一版本。"
        >
          <textarea
            id="site-custom-config"
            className={fieldClass('textarea mono', validation.customConfigError)}
            rows={10}
            spellCheck={false}
            value={form.custom_config}
            disabled={disabled}
            placeholder={'# 例如：为站点追加安全响应头\nadd_header X-Frame-Options SAMEORIGIN always;'}
            onChange={(event) => onCustomConfigChange(event.target.value)}
          />
        </Field>
      </section>

      <section className="stack gap-10" role="region" aria-label="站点配置文件">
        <div className="section-heading">
          <div>
            <div className="form-section-title">站点配置文件（只读）</div>
            <span className="micro muted">
              直接查看系统为当前生效版本渲染的站点 NGINX 配置文件。
            </span>
          </div>
          {siteId && (
            <button
              type="button"
              className="button small"
              onClick={reload}
              disabled={loading}
            >
              <RefreshCw size={13} /> 刷新
            </button>
          )}
        </div>

        {!siteId && (
          <InlineNote tone="info">
            站点保存并生效后，这里会显示系统生成的站点配置文件
            （<code>sites/site_&lt;站点标识&gt;.conf</code>）。
          </InlineNote>
        )}

        {siteId && (
          <>
            {dirty && (
              <InlineNote tone="warn">
                当前有未保存的更改；下方展示的是当前生效版本生成的配置文件，保存并生效后更新。
              </InlineNote>
            )}
            {loading && !config && (
              <LoadingBlock rows={5} label="正在加载站点 Nginx 配置" />
            )}
            {error !== null && (
              <InlineNote tone="danger">
                <div className="stack gap-8">
                  <span>
                    <strong>读取站点配置失败：</strong>
                    {problem?.detail || '无法生成当前站点的 NGINX 配置文件。'}
                  </span>
                  <div>
                    <button
                      type="button"
                      className="button small"
                      onClick={reload}
                    >
                      重试
                    </button>
                  </div>
                </div>
              </InlineNote>
            )}
            {config && (
              <NginxConfigPreview
                filename={config.filename}
                sha256={config.sha256}
                content={config.content}
                meta={' · 版本 ' + config.revision}
                ariaLabel="站点 Nginx 配置"
              />
            )}
          </>
        )}
      </section>
    </div>
  );
}
