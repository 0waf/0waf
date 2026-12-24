import { useEffect, useState } from 'react';
import type { Certificate } from '../../api/types';
import { InlineNote, Panel } from '../ui';

function certificateBaseURL(): string {
  const origin = typeof window === 'undefined' ? '' : window.location.origin;
  const path = '/api/v1/certificates';
  return origin ? `${origin}${path}` : path;
}

function createExample(url: string): string {
  return `POST ${url}
Content-Type: application/json
X-API-Key: <API_KEY>

{
  "name": "example.com-2026",
  "cert": "-----BEGIN CERTIFICATE-----\\n...\\n-----END CERTIFICATE-----",
  "privkey": "-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----"
}`;
}

function updateExample(url: string): string {
  return `PATCH ${url}
Content-Type: application/json
X-API-Key: <API_KEY>

{
  "cert": "-----BEGIN CERTIFICATE-----\\n...\\n-----END CERTIFICATE-----",
  "privkey": "-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----"
}`;
}

export function CertificateAPIImportGuide({
  certificates = [],
}: {
  certificates?: Certificate[];
}) {
  const [selectedId, setSelectedId] = useState('');
  useEffect(() => {
    if (selectedId && !certificates.some((certificate) => certificate.id === selectedId)) {
      setSelectedId('');
    }
  }, [certificates, selectedId]);

  const baseURL = certificateBaseURL();
  const updateURL = selectedId
    ? `${baseURL}/${selectedId}`
    : `${baseURL}/<证书ID>`;

  return (
    <Panel
      title="接口导入说明"
      subtitle="外部系统通过 X-API-Key 调用证书创建和更新接口。"
    >
      <div className="panel-body stack gap-16">
        <InlineNote tone="info">
          请求头必须包含 <code>X-API-Key: &lt;API_KEY&gt;</code> 与{' '}
          <code>Content-Type: application/json</code>；无需登录 Cookie 或 CSRF token。
          证书必须通过 PEM/证书链/私钥匹配校验。
        </InlineNote>

        <section className="stack gap-10" aria-label="创建证书接口示例">
          <h3 className="panel-title">创建证书</h3>
          <p className="micro muted">
            端点：<code>{baseURL}</code>。请求体必须包含{' '}
            <code>name</code>，且名称不能与已有证书重名。
          </p>
          <pre className="api-example">{createExample(baseURL)}</pre>
        </section>

        <section className="stack gap-10" aria-label="更新证书接口示例">
          <h3 className="panel-title">更新证书</h3>
          <div className="form-field">
            <label htmlFor="certificate-api-update-target">目标证书</label>
            <select
              id="certificate-api-update-target"
              value={selectedId}
              disabled={certificates.length === 0}
              onChange={(event) => setSelectedId(event.target.value)}
            >
              <option value="">
                {certificates.length === 0
                  ? '暂无已导入证书'
                  : '请选择要更新的证书（示例将补全 ID）'}
              </option>
              {certificates.map((certificate) => (
                <option key={certificate.id} value={certificate.id}>
                  {certificate.name}（{certificate.id}）
                </option>
              ))}
            </select>
          </div>
          <p className="micro muted">
            端点：<code>{updateURL}</code>。按证书 ID 更新已有证书；
            新证书的到期时间必须严格晚于当前证书，相同证书重复更新会幂等成功。
          </p>
          <pre className="api-example">{updateExample(updateURL)}</pre>
        </section>
      </div>
    </Panel>
  );
}
