import { Link } from 'react-router-dom';
import { Network, ShieldCheck } from 'lucide-react';
import type { Certificate, Listener } from '../api/types';
import {
  type SiteConfigForm,
  type SiteConfigValidation,
} from '../lib/siteConfig';
import {
  certificateStatusLabel,
  certificateStatusTone,
  formatListenerEndpoint,
} from '../lib/resources';
import { formatDateTime } from '../lib/format';
import { Field, InlineNote, KvRow, LoadingBlock, Tag, fieldClass } from './ui';
import { SiteUpstreamEditor } from './SiteUpstreamEditor';
import { SiteRequestOptionsEditor } from './SiteRequestOptionsEditor';

export function SiteBasicsEditor({
  form,
  listeners,
  certificates,
  certificatesLoading,
  certificateLoadError,
  onReloadCertificates,
  validation,
  onChange,
  disabled = false,
}: {
  form: SiteConfigForm;
  listeners: Listener[];
  certificates?: Certificate[];
  certificatesLoading: boolean;
  certificateLoadError: unknown;
  onReloadCertificates: () => void;
  validation: SiteConfigValidation;
  onChange: (next: SiteConfigForm) => void;
  disabled?: boolean;
}) {
  const hasHTTPSListener = validation.hasHTTPSListener;
  const selectedCertificate = form.certificate_id && certificates
    ? certificates.find((certificate) => certificate.id === form.certificate_id)
    : undefined;
  const missingCertificate = Boolean(form.certificate_id)
    && Boolean(certificates)
    && !selectedCertificate;

  const toggleListener = (listenerID: string, checked: boolean) => {
    const nextIDs = checked
      ? Array.from(new Set([...form.listener_ids, listenerID]))
      : form.listener_ids.filter((id) => id !== listenerID);
    const nextHasHTTPS = listeners.some(
      (listener) => nextIDs.includes(listener.id) && listener.protocol === 'https',
    );
    onChange({
      ...form,
      listener_ids: nextIDs,
      certificate_id: nextHasHTTPS ? form.certificate_id : '',
    });
  };

  return (
    <div className="stack gap-16">
      {listeners.length === 0 && (
        <InlineNote tone="info">
          还没有监听器。可以先保存站点配置，稍后
          <Link to="/listeners"> 添加监听器 </Link>
          后再回来为站点绑定。
        </InlineNote>
      )}

      <section className="stack gap-10" role="region" aria-label="监听器与域名">
        <div className="form-section-title">
          <Network size={15} aria-hidden="true" /> 监听器与域名
        </div>
        <span className="micro muted">
          一个站点绑定一个域名；可同时选择多个监听器（例如 HTTP 与 HTTPS）。
          站点下所有路径都会转发到同一个上游池并接受当前策略检测。
        </span>

        <Field
          label="监听器"
          error={validation.listenerError}
          hint="可选，可同时选择多个监听器；未选择时站点配置会保存但暂不对外提供服务。只有选择 HTTPS 监听器时才需要配置证书。"
        >
          <div
            className="check-grid"
            role="group"
            aria-label="选择监听器"
          >
            {listeners.map((listener) => {
              const checked = form.listener_ids.includes(listener.id);
              return (
                <label
                  key={listener.id}
                  className={`check-card ${checked ? 'is-selected' : ''}`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={disabled}
                    aria-label={formatListenerEndpoint(listener, 'label')}
                    onChange={(event) => toggleListener(listener.id, event.target.checked)}
                  />
                  <span className="stack gap-4">
                    <strong>{formatListenerEndpoint(listener, 'label')}</strong>
                    <span className="micro muted">
                      {listener.protocol === 'https'
                        ? 'HTTPS 监听器，需要为站点选择证书'
                        : 'HTTP 监听器，无需证书'}
                    </span>
                  </span>
                </label>
              );
            })}
          </div>
        </Field>
        {listeners.length > 0 && form.listener_ids.length === 0 && (
          <InlineNote tone="info">
            当前未选择监听器，保存后站点暂不监听任何端口。
          </InlineNote>
        )}

        <div className="form-grid">
          <Field
            label="站点域名"
            htmlFor="site-host"
            required
            error={validation.hostError}
            hint="精确匹配的域名或 IP，例如 app.example.test；不能包含端口、通配符或路径。"
          >
            <input
              id="site-host"
              className={fieldClass('input', validation.hostError)}
              value={form.host}
              disabled={disabled}
              autoComplete="off"
              placeholder="app.example.test"
              onChange={(event) => onChange({
                ...form,
                host: event.target.value,
              })}
            />
          </Field>
        </div>

        <div className="stack gap-10" role="region" aria-label="TLS 证书">
          <div className="form-section-title">
            <ShieldCheck size={15} aria-hidden="true" /> TLS 证书
          </div>
          <Field
            label="站点证书"
            htmlFor="site-certificate"
            required={hasHTTPSListener}
            error={hasHTTPSListener ? validation.certificateError : undefined}
            hint={hasHTTPSListener
              ? '已选择 HTTPS 监听器，必须为该站点选择一个已导入证书。'
              : '只有选择 HTTPS 监听器后才能选择证书。'}
          >
            {!hasHTTPSListener ? (
              <select
                id="site-certificate"
                className="select"
                value=""
                disabled
              >
                <option value="">仅 HTTPS 监听器需要证书</option>
              </select>
            ) : certificatesLoading && !certificates ? (
              <LoadingBlock rows={2} label="正在加载证书列表" />
            ) : certificateLoadError && !certificates ? (
              <div className="stack gap-8">
                <InlineNote tone="warn">
                  证书列表暂时无法加载。当前选择的证书会保留；请重试加载后再更换证书。
                </InlineNote>
                <div className="actions">
                  <button
                    type="button"
                    className="button small"
                    onClick={onReloadCertificates}
                    disabled={disabled}
                  >
                    重试加载证书
                  </button>
                  <Link className="button small" to="/certificates">证书管理</Link>
                </div>
              </div>
            ) : (
              <select
                id="site-certificate"
                className={fieldClass('select', validation.certificateError)}
                value={form.certificate_id}
                disabled={disabled}
                onChange={(event) => onChange({
                  ...form,
                  certificate_id: event.target.value,
                })}
              >
                <option value="">请选择证书</option>
                {form.certificate_id && missingCertificate && (
                  <option value={form.certificate_id}>
                    当前已绑定证书（不在列表中）
                  </option>
                )}
                {(certificates ?? []).map((certificate) => (
                  <option key={certificate.id} value={certificate.id}>
                    {certificate.name} · {certificate.common_name || '—'} · {certificateStatusLabel(certificate.status)}
                  </option>
                ))}
              </select>
            )}
          </Field>
          {hasHTTPSListener && (
            <div className="actions micro muted">
              <Link to="/certificates">前往证书管理导入或轮换证书</Link>
            </div>
          )}
          {selectedCertificate && hasHTTPSListener && (
            <dl className="kv">
              <KvRow label="证书状态">
                <Tag tone={certificateStatusTone(selectedCertificate.status)}>
                  {certificateStatusLabel(selectedCertificate.status)}
                </Tag>
              </KvRow>
              <KvRow label="有效期">
                <span>
                  {formatDateTime(selectedCertificate.not_before)} ~ {formatDateTime(selectedCertificate.not_after)}
                </span>
              </KvRow>
            </dl>
          )}
        </div>
      </section>

      <SiteUpstreamEditor
        form={form}
        validation={validation}
        onChange={onChange}
        disabled={disabled}
      />

      <SiteRequestOptionsEditor
        form={form}
        validation={validation}
        onChange={onChange}
        disabled={disabled}
      />
    </div>
  );
}
