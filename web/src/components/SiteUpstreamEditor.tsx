import { Plus, Trash2, Waypoints } from 'lucide-react';
import {
  emptyServerDraft,
  type SiteConfigForm,
  type SiteConfigValidation,
} from '../lib/siteConfig';
import { UPSTREAM_ALGORITHMS, MAX_HEALTH_MAX_FAILS } from '../lib/resources';
import { MAX_UPSTREAM_WEIGHT } from '../lib/resources';
import { Field, Toggle, fieldClass } from './ui';

export function SiteUpstreamEditor({
  form,
  validation,
  onChange,
  disabled = false,
}: {
  form: SiteConfigForm;
  validation: SiteConfigValidation;
  onChange: (next: SiteConfigForm) => void;
  disabled?: boolean;
}) {
  const updateUpstream = (patch: Partial<SiteConfigForm['upstream']>) => {
    onChange({ ...form, upstream: { ...form.upstream, ...patch } });
  };
  const updateServer = (
    serverKey: string,
    patch: Partial<SiteConfigForm['upstream']['servers'][number]>,
  ) => {
    updateUpstream({
      servers: form.upstream.servers.map((server) => (
        server.key === serverKey ? { ...server, ...patch } : server
      )),
    });
  };
  const addServer = () => {
    updateUpstream({ servers: [...form.upstream.servers, emptyServerDraft()] });
  };
  const removeServer = (serverKey: string) => {
    updateUpstream({
      servers: form.upstream.servers.filter((server) => server.key !== serverKey),
    });
  };

  return (
    <section className="stack gap-10" role="region" aria-label="上游池">
      <div className="section-heading">
        <div>
          <div className="form-section-title">
            <Waypoints size={15} aria-hidden="true" /> 上游服务器
          </div>
          <span className="micro muted">
            站点所有请求转发到这一个上游池；可配置多台服务器和负载均衡。
          </span>
        </div>
        <button
          type="button"
          className="button small"
          onClick={addServer}
          disabled={disabled}
        >
          <Plus size={13} /> 添加服务器
        </button>
      </div>

      <div className="form-grid">
        <Field
          label="回源协议"
          htmlFor="site-upstream-protocol"
          error={validation.upstreamErrors.protocol}
          hint="统一应用于整个上游池；选择 HTTPS 后可配置 SSL 选项。"
        >
          <select
            id="site-upstream-protocol"
            className={fieldClass('select', validation.upstreamErrors.protocol)}
            value={form.upstream.protocol}
            disabled={disabled}
            onChange={(event) => updateUpstream({
              protocol: event.target.value as SiteConfigForm['upstream']['protocol'],
            })}
          >
            <option value="http">HTTP</option>
            <option value="https">HTTPS</option>
          </select>
        </Field>
        <Field
          label="回源 Host（可选）"
          htmlFor="site-upstream-host"
          error={validation.upstreamHostError}
          hint="发送给上游的 Host 请求头；留空时使用 proxy_set_header Host $host;。支持域名、IP 或 host:port。"
        >
          <input
            id="site-upstream-host"
            className={fieldClass('input mono', validation.upstreamHostError)}
            value={form.upstream_host}
            disabled={disabled}
            autoComplete="off"
            placeholder={form.host.trim() || 'app.example.test'}
            onChange={(event) => onChange({
              ...form,
              upstream_host: event.target.value,
            })}
          />
        </Field>
      </div>

      {form.upstream.protocol === 'https' && (
        <div className="form-grid three">
          <div className="form-switch-cell">
            <Toggle
              label="SSL Server Name（SNI）"
              description="proxy_ssl_server_name，默认开启"
              checked={form.upstream.proxy_ssl_server_name}
              disabled={disabled}
              onChange={(checked) => updateUpstream({
                proxy_ssl_server_name: checked,
              })}
            />
          </div>
          <div className="form-switch-cell">
            <Toggle
              label="校验上游证书"
              description="proxy_ssl_verify，默认开启"
              checked={form.upstream.proxy_ssl_verify}
              disabled={disabled}
              onChange={(checked) => updateUpstream({
                proxy_ssl_verify: checked,
              })}
            />
          </div>
          <Field
            label="SSL Name（proxy_ssl_name，可选）"
            htmlFor="site-upstream-ssl-name"
            error={validation.upstreamErrors.proxy_ssl_name}
            hint="仅支持域名或 IP；留空时不输出 proxy_ssl_name 指令。"
          >
            <input
              id="site-upstream-ssl-name"
              className={fieldClass('input mono', validation.upstreamErrors.proxy_ssl_name)}
              value={form.upstream.proxy_ssl_name}
              disabled={disabled}
              autoComplete="off"
              placeholder={form.host.trim() || 'origin.example.test'}
              onChange={(event) => updateUpstream({
                proxy_ssl_name: event.target.value,
              })}
            />
          </Field>
        </div>
      )}

      <div className="form-grid three">
        <Field
          label="负载均衡算法"
          htmlFor="site-upstream-algorithm"
          error={validation.upstreamErrors.algorithm}
        >
          <select
            id="site-upstream-algorithm"
            className={fieldClass('select', validation.upstreamErrors.algorithm)}
            value={form.upstream.algorithm}
            disabled={disabled}
            onChange={(event) => updateUpstream({
              algorithm: event.target.value as SiteConfigForm['upstream']['algorithm'],
              hash_key: event.target.value === 'hash' ? form.upstream.hash_key : '',
            })}
          >
            {UPSTREAM_ALGORITHMS.map((item) => (
              <option key={item.value} value={item.value}>{item.label}</option>
            ))}
          </select>
        </Field>
        {form.upstream.algorithm === 'hash' && (
          <Field
            label="哈希变量"
            htmlFor="site-upstream-hash-key"
            required
            error={validation.upstreamErrors.hash_key}
            hint="例如 $request_uri"
          >
            <input
              id="site-upstream-hash-key"
              className={fieldClass('input mono', validation.upstreamErrors.hash_key)}
              value={form.upstream.hash_key}
              disabled={disabled}
              autoComplete="off"
              placeholder="$request_uri"
              onChange={(event) => updateUpstream({ hash_key: event.target.value })}
            />
          </Field>
        )}
        <div className="form-switch-cell">
          <Toggle
            label="启用被动健康检查"
            description="失败次数与超时至少填写一项"
            checked={form.upstream.health_enabled}
            onChange={(checked) => updateUpstream({ health_enabled: checked })}
          />
        </div>
        {form.upstream.health_enabled && (
          <>
            <Field
              label="最大失败次数"
              htmlFor="site-upstream-max-fails"
              error={validation.upstreamErrors.max_fails}
            >
              <input
                id="site-upstream-max-fails"
                className={fieldClass('input', validation.upstreamErrors.max_fails)}
                type="number"
                min={0}
                max={MAX_HEALTH_MAX_FAILS}
                value={form.upstream.max_fails}
                disabled={disabled}
                onChange={(event) => updateUpstream({ max_fails: event.target.value })}
              />
            </Field>
            <Field
              label="失败超时"
              htmlFor="site-upstream-fail-timeout"
              error={validation.upstreamErrors.fail_timeout}
              hint="例如 10s"
            >
              <input
                id="site-upstream-fail-timeout"
                className={fieldClass('input mono', validation.upstreamErrors.fail_timeout)}
                value={form.upstream.fail_timeout}
                disabled={disabled}
                autoComplete="off"
                placeholder="10s"
                onChange={(event) => updateUpstream({ fail_timeout: event.target.value })}
              />
            </Field>
          </>
        )}
      </div>

      {validation.upstreamErrors.health_check && (
        <span className="error-text" role="alert">
          {validation.upstreamErrors.health_check}
        </span>
      )}
      {validation.upstreamErrors.servers && (
        <span className="error-text" role="alert">
          {validation.upstreamErrors.servers}
        </span>
      )}

      {form.upstream.servers.length === 0 && (
        <div className="empty-inline">至少添加一台上游服务器。</div>
      )}

      {form.upstream.servers.map((server, index) => {
        const errors = validation.serverErrors[server.key] ?? {};
        const invalid = Object.keys(errors).length > 0;
        return (
          <div
            key={server.key}
            className="stack gap-10"
            style={{
              padding: 12,
              border: `1px solid ${invalid ? 'var(--danger)' : 'var(--line)'}`,
              borderRadius: 6,
              background: 'var(--surface-3)',
            }}
          >
            <div className="section-heading">
              <strong>服务器 {index + 1}</strong>
              <button
                type="button"
                className="button small"
                onClick={() => removeServer(server.key)}
                disabled={disabled || form.upstream.servers.length <= 1}
                aria-label={`删除服务器 ${index + 1}`}
              >
                <Trash2 size={13} /> 删除
              </button>
            </div>
            <div className="form-grid three">
              <Field
                label={`服务器 ${index + 1} 地址`}
                htmlFor={`site-server-address-${server.key}`}
                required
                error={errors.address}
                hint="host:port；IPv6 使用 [地址]:端口"
              >
                <input
                  id={`site-server-address-${server.key}`}
                  className={fieldClass('input mono', errors.address)}
                  value={server.address}
                  disabled={disabled}
                  autoComplete="off"
                  placeholder="127.0.0.1:8080"
                  onChange={(event) => updateServer(server.key, {
                    address: event.target.value,
                  })}
                />
              </Field>
              <Field
                label={`服务器 ${index + 1} 权重`}
                htmlFor={`site-server-weight-${server.key}`}
                error={errors.weight}
              >
                <input
                  id={`site-server-weight-${server.key}`}
                  className={fieldClass('input', errors.weight)}
                  type="number"
                  min={1}
                  max={MAX_UPSTREAM_WEIGHT}
                  value={server.weight}
                  disabled={disabled}
                  onChange={(event) => updateServer(server.key, {
                    weight: event.target.value,
                  })}
                />
              </Field>
              <div className="form-switch-cell">
                <Toggle
                  label="启用此服务器"
                  description="停用后不参与转发"
                  checked={server.enabled}
                  onChange={(checked) => updateServer(server.key, {
                    enabled: checked,
                  })}
                />
              </div>
            </div>
          </div>
        );
      })}
    </section>
  );
}
