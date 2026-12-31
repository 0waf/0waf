import { useEffect, useMemo, useState } from 'react';
import { buildRuleCatalogIndex } from '../lib/eventLabels';
import { Pencil, Plus, Save, Trash2 } from 'lucide-react';
import { toProblem } from '../api/client';
import { useApiClient } from '../api/context';
import type {
  CustomRuleTestResult,
  GlobalCustomRule,
  PolicyDocument,
} from '../api/types';
import { useAsyncAction } from '../hooks/useAsyncAction';
import { useAsyncData } from '../hooks/useAsyncData';
import {
  clonePolicy,
  normalizePolicyDocument,
  validatePolicyForEditing,
} from '../lib/policy';
import {
  customRuleDisplayName,
} from '../lib/ruleLabels';
import {
  policySectionInvalidMap,
  POLICY_SECTIONS,
  type PolicySection,
} from '../lib/policySections';
import {
  ErrorState,
  LoadingBlock,
  Panel,
  Tag,
} from '../components/ui';
import { EmptyRulesBanner } from '../components/EmptyRulesBanner';
import { PolicySectionEditor } from '../components/policy/PolicySectionEditor';
import {
  CustomRuleEditor,
  customRuleDraftFromRule,
  newCustomRuleDraft,
  type CustomRuleDraft,
} from '../components/policy/CustomRuleEditor';
import { CustomRuleSummary } from '../components/policy/CustomRuleSummary';
import { RuleCard } from '../components/policy/primitives';
import { usePageSubtitle } from '../components/PageChrome';
import { PageNotices, PageToolbar } from '../components/PageToolbar';
import { useToast } from '../state/ToastContext';

export function RulePolicyPage() {
  const client = useApiClient();
  const toast = useToast();
  const policyQuery = useAsyncData('rule-policy-page', () => client.getRulePolicy());
  const catalogQuery = useAsyncData('rule-policy-catalog', () => client.getRuleCatalog());
  const [activeSection, setActiveSection] = useState<PolicySection>('basics');
  const [defaultDraft, setDefaultDraft] = useState<PolicyDocument | null>(null);
  const saveAction = useAsyncAction<'default' | 'rule' | 'delete' | 'test'>();
  const savingDefault = saveAction.busy === 'default';
  const savingRule = saveAction.busy === 'rule';
  const deletingRule = saveAction.busy === 'delete';
  const testingRule = saveAction.busy === 'test';
  const [editingDraft, setEditingDraft] = useState<CustomRuleDraft | null>(null);
  const [testRequest, setTestRequest] = useState('');
  const [testResult, setTestResult] = useState<CustomRuleTestResult | null>(null);

  useEffect(() => {
    if (policyQuery.data && !defaultDraft) {
      setDefaultDraft(normalizePolicyDocument(policyQuery.data.default_policy));
    }
  }, [policyQuery.data, defaultDraft]);

  const customRules = policyQuery.data?.custom_rules ?? [];
  const familyNames = useMemo(
    () => buildRuleCatalogIndex(catalogQuery.data).families,
    [catalogQuery.data],
  );

  const policyValidation = useMemo(
    () => (defaultDraft ? validatePolicyForEditing(defaultDraft) : null),
    [defaultDraft],
  );
  const sectionInvalid = policySectionInvalidMap(policyValidation);
  usePageSubtitle('全局管理默认防护策略与自定义漏洞规则库；站点未覆盖时继承默认防护设置。');


  const startCreateRule = () => {
    setTestRequest('');
    setTestResult(null);
    setEditingDraft(newCustomRuleDraft());
  };

  const startEditRule = (rule: GlobalCustomRule) => {
    setTestRequest('');
    setTestResult(null);
    setEditingDraft(customRuleDraftFromRule(rule));
  };

  const closeRuleEditor = () => {
    setEditingDraft(null);
    setTestRequest('');
    setTestResult(null);
  };

  const updateDefault = (mutate: (next: PolicyDocument) => void) => {
    setDefaultDraft((current) => {
      if (!current) return current;
      const next = clonePolicy(current);
      mutate(next);
      return next;
    });
  };

  const saveDefault = async () => {
    if (!defaultDraft || savingDefault) return;
    if (policyValidation && !policyValidation.valid) {
      toast.error('配置校验未通过', new Error('请先修正标红的配置项后再保存。'));
      return;
    }
    await saveAction.run('default', async () => {
      try {
        const saved = await client.updateDefaultProtectionPolicy(defaultDraft);
        setDefaultDraft(normalizePolicyDocument(saved));
        toast.success('防护策略已保存并生效');
      } catch (error) {
        toast.error('保存防护策略失败', error);
        throw error;
      }
    });
  };

  const saveRule = async (payload: GlobalCustomRule) => {
    if (!editingDraft || savingRule) return;
    const isNew = editingDraft.isNew;
    await saveAction.run('rule', async () => {
      try {
        if (isNew) {
          const saved = await client.createCustomRule(payload);
          toast.success('自定义规则已创建', saved.id);
        } else {
          await client.updateCustomRule(payload.id, payload);
          toast.success('自定义规则已更新');
        }
        closeRuleEditor();
        policyQuery.reload();
      } catch (error) {
        toast.error('保存自定义规则失败', error);
        throw error;
      }
    });
  };

  const testRule = async (payload: GlobalCustomRule) => {
    if (savingRule || testingRule) return;
    await saveAction.run('test', async () => {
      try {
        const result = await client.testCustomRule(payload, testRequest);
        setTestResult(result);
      } catch (error) {
        setTestResult(null);
        toast.error('测试自定义规则失败', error);
        throw error;
      }
    });
  };

  const deleteRule = async (rule: GlobalCustomRule) => {
    if (!window.confirm(`确定删除自定义规则“${rule.name || rule.id}”吗？`)) return;
    await saveAction.run('delete', async () => {
      try {
        await client.deleteCustomRule(rule.id);
        toast.success('自定义规则已删除');
        if (editingDraft?.rule.id === rule.id) {
          closeRuleEditor();
        }
        policyQuery.reload();
      } catch (error) {
        const problem = toProblem(error);
        toast.error('删除自定义规则失败', problem.detail || error);
        throw error;
      }
    });
  };

  const renderPolicySection = () => {
    if (!defaultDraft || !policyValidation) return null;
    return (
      <PolicySectionEditor
        section={activeSection}
        document={defaultDraft}
        validation={policyValidation}
        catalog={catalogQuery.data}
        catalogLoading={catalogQuery.loading}
        catalogError={catalogQuery.error}
        onRetryCatalog={catalogQuery.reload}
        onUpdateDocument={updateDefault}
      />
    );
  };

  if (policyQuery.loading && !policyQuery.data) {
    return (
      <div className="page">
        <h1 className="sr-only">防护策略</h1>
        <Panel><LoadingBlock rows={8} label="正在加载防护策略" /></Panel>
      </div>
    );
  }

  if (policyQuery.error && !policyQuery.data) {
    return (
      <div className="page">
        <h1 className="sr-only">防护策略</h1>
        <Panel><ErrorState error={policyQuery.error} onRetry={policyQuery.reload} /></Panel>
      </div>
    );
  }

  const activeSectionMeta = POLICY_SECTIONS.find((section) => section.id === activeSection);
  const saveButton = (
    <button
      type="button"
      className="button small primary"
      onClick={saveDefault}
      disabled={savingDefault || Boolean(policyValidation && !policyValidation.valid)}
    >
      <Save size={14} /> {savingDefault ? '保存中…' : '保存并生效'}
    </button>
  );

  return (
    <div className="page">
      <h1 className="sr-only">防护策略</h1>

      {catalogQuery.data && catalogQuery.data.vuln.length === 0 && (
        <PageNotices>
          <EmptyRulesBanner />
        </PageNotices>
      )}

      <PageToolbar
        leading={(
          <div className="tab-bar" role="tablist" aria-label="防护策略分区">
            {POLICY_SECTIONS.map((section) => (
              <button
                key={section.id}
                type="button"
                role="tab"
                id={`rule-policy-tab-${section.id}`}
                aria-selected={activeSection === section.id}
                aria-controls={`rule-policy-panel-${section.id}`}
                className={`tab ${activeSection === section.id ? 'active' : ''}`}
                onClick={() => setActiveSection(section.id)}
              >
                {section.label}
                {sectionInvalid[section.id] && <Tag tone="danger">需修正</Tag>}
              </button>
            ))}
          </div>
        )}
        actions={activeSection === 'custom' ? (
          <button
            type="button"
            className="button small primary"
            onClick={startCreateRule}
          >
            <Plus size={14} /> 添加自定义规则
          </button>
        ) : defaultDraft && policyValidation ? saveButton : undefined}
        actionsLabel="防护策略操作"
      />

      {activeSection !== 'custom' && defaultDraft && policyValidation && (
        <div
          role="tabpanel"
          id={`rule-policy-panel-${activeSection}`}
          aria-labelledby={`rule-policy-tab-${activeSection}`}
        >
          <Panel
            title={activeSectionMeta?.label ?? '防护策略'}
            subtitle={activeSection === 'basics'
              ? '配置默认防护模式、故障策略、通用漏洞防护与漏洞防护规则；站点未显式覆盖时继承，保存后立即生效。'
              : '保存为全局默认配置；新建站点未显式修改时继承这些默认值。'}
          >
            <div className="panel-body stack gap-16">
              {renderPolicySection()}
            </div>
          </Panel>
        </div>
      )}

      {activeSection === 'custom' && (
        <div
          role="tabpanel"
          id="rule-policy-panel-custom"
          aria-labelledby="rule-policy-tab-custom"
        >
          <Panel
            title="自定义规则"
            subtitle="全局自定义漏洞规则库，支持置信度、检测字段、匹配方式、正则/字面量、requires 与 keys 锚定。"
          >
            <div className="panel-body stack gap-16">
              {policyQuery.loading && !policyQuery.data && (
                <LoadingBlock rows={4} label="正在加载自定义规则" />
              )}
              {editingDraft && (
                <CustomRuleEditor
                  draft={editingDraft}
                  familyNames={familyNames}
                  saving={savingRule}
                  testing={testingRule}
                  testRequest={testRequest}
                  testResult={testResult}
                  onChange={(draft) => {
                    setEditingDraft(draft);
                    setTestResult(null);
                  }}
                  onTestRequestChange={(value) => {
                    setTestRequest(value);
                    setTestResult(null);
                  }}
                  onTest={(rule) => { void testRule(rule); }}
                  onCancel={closeRuleEditor}
                  onSave={(rule) => { void saveRule(rule); }}
                />
              )}

              {customRules.length === 0 && !policyQuery.loading && !editingDraft && (
                <div className="empty-inline">
                  当前没有自定义规则。点击“添加自定义规则”创建全局规则。
                </div>
              )}

              {customRules.map((rule) => (
                <RuleCard
                  key={rule.id}
                  title={customRuleDisplayName(rule)}
                  action={(
                    <div className="actions">
                      <button
                        type="button"
                        className="button small"
                        onClick={() => startEditRule(rule)}
                      >
                        <Pencil size={13} /> 编辑
                      </button>
                      <button
                        type="button"
                        className="button small"
                        onClick={() => { void deleteRule(rule); }}
                        disabled={deletingRule}
                      >
                        <Trash2 size={13} /> 删除
                      </button>
                    </div>
                  )}
                >
                  <CustomRuleSummary rule={rule} />
                </RuleCard>
              ))}
            </div>
          </Panel>
        </div>
      )}
    </div>
  );
}
