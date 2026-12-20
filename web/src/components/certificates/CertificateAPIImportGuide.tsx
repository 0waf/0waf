import { InlineNote, Panel } from '../ui';

const CREATE_EXAMPLE = `POST /api/v1/certificates
Content-Type: application/json
X-API-Key: <API_KEY>

{
  "name": "example.com-2026",
  "cert": "-----BEGIN CERTIFICATE-----\\n...\\n-----END CERTIFICATE-----",
  "privkey": "-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----"
}`;

const UPDATE_EXAMPLE = `PATCH /api/v1/certificates/<证书ID>
Content-Type: application/json
X-API-Key: <API_KEY>

{
  "cert": "-----BEGIN CERTIFICATE-----\\n...\\n-----END CERTIFICATE-----",
  "privkey": "-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----"
}`;

export function CertificateAPIImportGuide() {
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
            端点：<code>POST /api/v1/certificates</code>。请求体必须包含{' '}
            <code>name</code>，且名称不能与已有证书重名。
          </p>
          <pre className="api-example">{CREATE_EXAMPLE}</pre>
        </section>

        <section className="stack gap-10" aria-label="更新证书接口示例">
          <h3 className="panel-title">更新证书</h3>
          <p className="micro muted">
            端点：<code>PATCH /api/v1/certificates/&#123;id&#125;</code>。按证书 ID
            更新已有证书；新证书的到期时间必须严格晚于当前证书。
          </p>
          <pre className="api-example">{UPDATE_EXAMPLE}</pre>
        </section>
      </div>
    </Panel>
  );
}
