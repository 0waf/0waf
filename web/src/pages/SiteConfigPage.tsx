import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowLeft,
  RotateCw,
  Save,
  Trash2,
} from 'lucide-react';
import { formatDateTime } from '../lib/format';
import { POLICY_SECTIONS } from '../lib/policySections';
import { friendlySiteError } from '../lib/problemPresentation';
import {
  useSiteConfigEditor,
  type PolicyConfigTab,
  type SiteConfigTab,
} from '../hooks/useSiteConfigEditor';
import {
  ErrorState,
  Field,
  InlineNote,
  LoadingBlock,
  Panel,
  Tag, fieldClass } from '../components/ui';
import { SiteHistoryPanel } from '../components/SiteHistoryPanel';
import { SiteConfigOverview } from '../components/SiteConfigOverview';
import { SiteBasicsEditor } from '../components/SiteBasicsEditor';
import { SiteAdvancedPanel } from '../components/SiteAdvancedPanel';
import { BlockPageEditor } from '../components/BlockPageEditor';
import { CustomRuleRefsEditor } from '../components/policy/CustomRuleRefsEditor';
import { PolicySectionEditor } from '../components/policy/PolicySectionEditor';

export function SiteConfigPage() {
  const {
    siteId,
    isNew,
    siteName,
    queries: {
      catalogQuery,
      rulePolicyQuery,
      listenersQuery,
      certificatesQuery,
      siteQuery,
    },
    state: {
      form,
      etag,
      activeRevision,
      configSha,
      updatedAt,
      revisions,
      saveError,
      busy,
      listeners,
      document,
      dirty,
      customRuleDefinitions,
      saveProblem,
      deleting,
    },
    validation: {
      validation,
      editingValidation,
      basicInvalid,
      policyInvalid,
      advancedInvalid,
      blockPageInvalid,
      policySectionInvalid,
      customValidation,
    },
    actions: {
      updateName,
      updateForm,
      updatePolicy,
      updateCustomConfig,
      updateBlockPage,
      updateCustomRules,
      save,
      reload,
      handleRestored,
      remove,
    },
  } = useSiteConfigEditor();

  const [activeTab, setActiveTab] = useState<SiteConfigTab>('basic');
  const [activePolicyTab, setActivePolicyTab] = useState<PolicyConfigTab>('basics');

  useEffect(() => {
    setActiveTab('basic');
    setActivePolicyTab('basics');
  }, [siteId]);

  if (!form && (listenersQuery.loading || (siteId && siteQuery.loading))) {
    return (
      <div className="page">
        <div className="page-head">
          <div>
            <p className="eyebrow">{isNew ? '防护站点' : '站点配置'}</p>
            <h1 className="page-title">{siteName}</h1>
            <p className="page-subtitle">正在加载站点配置。</p>
          </div>
        </div>
        <Panel><LoadingBlock rows={8} label="正在加载站点配置" /></Panel>
      </div>
    );
  }

  if (!form && (siteQuery.error || listenersQuery.error)) {
    const loadError = siteQuery.error ?? listenersQuery.error;
    return (
      <div className="page">
        <div className="page-head">
          <div>
            <p className="eyebrow">{isNew ? '防护站点' : '站点配置'}</p>
            <h1 className="page-title">{siteName}</h1>
            <p className="page-subtitle">无法读取站点配置。</p>
          </div>
          <div className="actions"><Link className="button" to="/sites"><ArrowLeft size={15} /> 返回站点</Link></div>
        </div>
        <Panel>
          <div className="panel-body">
            <ErrorState
              error={new Error(friendlySiteError(loadError, '加载'))}
              onRetry={reload}
            />
          </div>
        </Panel>
      </div>
    );
  }

  const siteTabs: Array<{
    id: SiteConfigTab;
    label: string;
    invalid?: boolean;
  }> = [
    { id: 'basic', label: '基础配置', invalid: basicInvalid },
    { id: 'policy', label: '防护策略', invalid: policyInvalid },
    { id: 'block-page', label: '拦截页面', invalid: blockPageInvalid },
    { id: 'advanced', label: '高级配置', invalid: advancedInvalid },
  ];
  if (siteId) siteTabs.push({ id: 'history', label: '历史版本' });
  const displayName = form?.name.trim() || siteName;

  const renderPolicyPanel = () => {
    if (!document || !editingValidation) return null;
    return (
      <PolicySectionEditor
        section={activePolicyTab}
        document={document}
        validation={editingValidation}
        catalog={catalogQuery.data}
        catalogLoading={catalogQuery.loading}
        catalogError={catalogQuery.error}
        onRetryCatalog={catalogQuery.reload}
        onUpdateDocument={updatePolicy}
        renderCustom={() => (
          <CustomRuleRefsEditor
            policy={document.waf.vuln}
            definitions={customRuleDefinitions}
            siteMode={document.mode}
            validation={customValidation}
            loading={rulePolicyQuery.loading}
            error={rulePolicyQuery.error}
            onRetry={rulePolicyQuery.reload}
            onChange={updateCustomRules}
          />
        )}
      />
    );
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <p className="eyebrow">{isNew ? '防护站点' : '站点配置'}</p>
          <h1 className="page-title">{displayName}</h1>
          <p className="page-subtitle">
            {isNew
              ? '填写站点名称、监听器、域名、证书、上游与防护策略；保存后立即生效。'
              : '按页签修改站点配置并保存后立即生效；失败时会自动恢复上一版本。'}
          </p>
        </div>
        <div className="actions">
          <Link className="button" to="/sites"><ArrowLeft size={15} /> 返回站点</Link>
          <button
            type="button"
            className="button"
            onClick={reload}
            disabled={busy !== null}
          >
            <RotateCw size={14} /> {isNew ? '重置' : '重新加载'}
          </button>
          {!isNew && (
            <button
              type="button"
              className="button"
              disabled={busy !== null || deleting}
              onClick={() => {
                if (!window.confirm(
                  `确定删除防护站点“${displayName}”？\n\n`
                    + '删除后将立即停止该站点转发并移除全部配置版本，无法恢复。',
                )) {
                  return;
                }
                void remove();
              }}
            >
              <Trash2 size={14} /> {deleting ? '正在删除…' : '删除站点'}
            </button>
          )}
        </div>
      </div>

      <div className="policy-layout">
        <form
          className="policy-main"
          onSubmit={(event) => {
            event.preventDefault();
            void save();
          }}
        >
          <div className="site-save-bar" role="region" aria-label="保存配置">
            <div className="site-save-status">
              <strong className={dirty ? 'unsaved' : ''}>
                {isNew
                  ? '尚未保存'
                  : dirty
                    ? '有未保存更改'
                    : '与当前生效版本一致'}
              </strong>
              <span className="micro muted">
                {isNew
                  ? '保存后立即创建站点并生效'
                  : `当前生效版本 ${activeRevision}${updatedAt ? ` · ${formatDateTime(updatedAt)}` : ''}`}
              </span>
            </div>
            <div className="actions">
              <button
                type="submit"
                className="button primary"
                disabled={!form || !validation?.valid || busy !== null}
              >
                {busy === 'save' && <span className="spinner" aria-hidden="true" />}
                <Save size={15} />
                {' '}
                {busy === 'save'
                  ? (isNew ? '正在创建并生效…' : '正在保存并生效…')
                  : (isNew ? '创建并生效' : '保存并生效')}
              </button>
            </div>
          </div>

          {validation && !validation.valid && (
            <InlineNote tone="warn">
              请先修正标红的配置项，再保存并生效
              {basicInvalid || policyInvalid || blockPageInvalid || advancedInvalid
                ? `（${[
                    basicInvalid ? '基础配置' : '',
                    policyInvalid ? '防护策略' : '',
                    blockPageInvalid ? '拦截页面' : '',
                    advancedInvalid ? '高级配置' : '',
                  ].filter(Boolean).join('、')}）`
                : ''}
              。
            </InlineNote>
          )}
          {saveProblem && (
            <InlineNote tone="danger">
              <div className="stack gap-10">
                <span>
                  <strong>保存失败：</strong>
                  {friendlySiteError(saveError, siteId ? '保存' : '创建')}
                </span>
                {saveProblem.status === 412 && (
                  <div>
                    <button type="button" className="button small" onClick={reload}>
                      重新加载配置
                    </button>
                  </div>
                )}
              </div>
            </InlineNote>
          )}

          <div
            className="tab-bar"
            role="tablist"
            aria-label="站点配置分区"
            style={{ margin: 0 }}
          >
            {siteTabs.map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                id={`site-tab-${tab.id}`}
                aria-selected={activeTab === tab.id}
                aria-controls={`site-tabpanel-${tab.id}`}
                className={`tab ${activeTab === tab.id ? 'active' : ''}`}
                onClick={() => setActiveTab(tab.id)}
              >
                {tab.label}
                {tab.invalid && <Tag tone="danger">需修正</Tag>}
              </button>
            ))}
          </div>

          {activeTab === 'basic' && form && validation && (
            <div
              role="tabpanel"
              id="site-tabpanel-basic"
              aria-labelledby="site-tab-basic"
            >
              <Panel
                title={isNew ? '新建防护站点' : '基础配置'}
                subtitle="配置监听器、站点域名、回源 Host、证书与上游池；保存后立即校验并生效。"
              >
                <div className="panel-body stack gap-16">
                  <section className="stack gap-10" role="region" aria-label="站点信息">
                    <div className="form-section-title">站点信息</div>
                    <div className="form-grid">
                      <Field
                        label="站点名称"
                        htmlFor="site-name"
                        required
                        error={validation.nameError}
                        hint={isNew
                          ? '1-64 个字母、数字、-、_ 或 .。'
                          : '1-64 个字母、数字、-、_ 或 .；修改名称后保存生效，站点标识保持不变。'}
                      >
                        <input
                          id="site-name"
                          className={fieldClass('input', validation.nameError)}
                          value={form.name}
                          disabled={busy !== null || deleting}
                          autoComplete="off"
                          placeholder="例如 shop.example"
                          onChange={(event) => updateName(event.target.value)}
                        />
                      </Field>
                    </div>
                  </section>
                  {Boolean(listenersQuery.error) && (
                    <InlineNote tone="danger">
                      <div className="stack gap-8">
                        <span>读取监听器失败，无法校验监听器配置。</span>
                        <div>
                          <button
                            type="button"
                            className="button small"
                            onClick={listenersQuery.reload}
                          >
                            重试
                          </button>
                        </div>
                      </div>
                    </InlineNote>
                  )}
                  <SiteBasicsEditor
                    form={form}
                    listeners={listeners}
                    certificates={certificatesQuery.data}
                    certificatesLoading={certificatesQuery.loading}
                    certificateLoadError={certificatesQuery.error}
                    onReloadCertificates={certificatesQuery.reload}
                    validation={validation}
                    disabled={busy !== null}
                    onChange={updateForm}
                  />
                </div>
              </Panel>
            </div>
          )}

          {activeTab === 'policy' && document && editingValidation && (
            <div
              role="tabpanel"
              id="site-tabpanel-policy"
              aria-labelledby="site-tab-policy"
            >
              <Panel
                title="防护策略"
                subtitle="配置基础防护、访问控制与请求检查；保存后立即校验并生效。"
              >
                <div className="panel-body stack gap-16">
                  <div
                    className="tab-bar policy-subtabs"
                    role="tablist"
                    aria-label="防护策略分区"
                  >
                    {POLICY_SECTIONS.map((section) => (
                      <button
                        key={section.id}
                        type="button"
                        role="tab"
                        id={`policy-tab-${section.id}`}
                        aria-selected={activePolicyTab === section.id}
                        aria-controls={`policy-panel-${section.id}`}
                        className={`tab ${activePolicyTab === section.id ? 'active' : ''}`}
                        onClick={() => setActivePolicyTab(section.id)}
                      >
                        {section.label}
                        {policySectionInvalid[section.id] && (
                          <Tag tone="danger">需修正</Tag>
                        )}
                      </button>
                    ))}
                  </div>

                  <div
                    role="tabpanel"
                    id={`policy-panel-${activePolicyTab}`}
                    aria-labelledby={`policy-tab-${activePolicyTab}`}
                    className="stack gap-16"
                  >
                    {renderPolicyPanel()}
                  </div>
                </div>
              </Panel>
            </div>
          )}

          {activeTab === 'block-page' && form && validation && (
            <div
              role="tabpanel"
              id="site-tabpanel-block-page"
              aria-labelledby="site-tab-block-page"
            >
              <Panel
                title="拦截页面"
                subtitle="默认继承全局拦截页面；可切换为自定义本站点页面，随站点版本保存和回滚。"
              >
                <div className="panel-body">
                  <BlockPageEditor
                    scope="site"
                    mode={form.block_page.mode}
                    pages={form.block_page.pages}
                    errors={validation.blockPage.errors}
                    generalError={validation.blockPage.generalError}
                    disabled={busy !== null}
                    onModeChange={(mode) =>
                      updateBlockPage({ ...form.block_page, mode })
                    }
                    onPagesChange={(pages) =>
                      updateBlockPage({ ...form.block_page, pages })
                    }
                  />
                </div>
              </Panel>
            </div>
          )}

          {activeTab === 'advanced' && form && validation && (
            <div
              role="tabpanel"
              id="site-tabpanel-advanced"
              aria-labelledby="site-tab-advanced"
            >
              <Panel
                title="高级配置"
                subtitle="查看系统生成的站点配置文件，并管理只追加到 server 块的自定义 NGINX 配置。"
              >
                <div className="panel-body">
                  <SiteAdvancedPanel
                    siteId={siteId}
                    activeRevision={activeRevision}
                    form={form}
                    validation={validation}
                    dirty={dirty}
                    disabled={busy !== null}
                    onCustomConfigChange={updateCustomConfig}
                  />
                </div>
              </Panel>
            </div>
          )}

          {activeTab === 'history' && siteId && (
            <div
              role="tabpanel"
              id="site-tabpanel-history"
              aria-labelledby="site-tab-history"
            >
              <SiteHistoryPanel
                siteId={siteId}
                activeRevision={activeRevision}
                revisions={revisions}
                etag={etag}
                dirty={dirty}
                onRestored={handleRestored}
                onReload={reload}
              />
            </div>
          )}
        </form>

        <div className="stack">
          <SiteConfigOverview
            siteId={siteId}
            isNew={isNew}
            siteName={displayName}
            activeRevision={activeRevision}
            updatedAt={updatedAt}
            etag={etag}
            configSha={configSha}
            form={form}
            document={document}
          />

          <InlineNote tone="info">
            保存后会立即校验并生效；如果失败，线上配置会保持上一版本，当前修改仍保留在表单中。
            高级配置可查看只读站点配置文件并添加自定义配置；历史版本可在“历史版本”页签中查看 Nginx 配置并一键恢复生效。
          </InlineNote>
        </div>
      </div>
    </div>
  );
}
