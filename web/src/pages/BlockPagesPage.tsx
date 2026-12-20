import { useEffect, useState } from 'react';
import { RotateCw, Save } from 'lucide-react';
import { toProblem } from '../api/client';
import { useApiClient } from '../api/context';
import { useAsyncAction } from '../hooks/useAsyncAction';
import { useAsyncData } from '../hooks/useAsyncData';
import {
  blockPageDocumentDraftFrom,
  blockPageDraftFingerprint,
  emptyBlockPageDocumentDraft,
  validateBlockPageDocumentDraft,
  type BlockPageDocumentDraft,
} from '../lib/blockPage';
import { BlockPageEditor } from '../components/BlockPageEditor';
import {
  ErrorState,
  InlineNote,
  LoadingBlock,
  Panel,
} from '../components/ui';
import { useToast } from '../state/ToastContext';

export function BlockPagesPage() {
  const client = useApiClient();
  const toast = useToast();
  const query = useAsyncData('block-page-global', () => client.getBlockPage());
  const action = useAsyncAction<'save'>();
  const [draft, setDraft] = useState<BlockPageDocumentDraft | null>(null);
  const [server, setServer] = useState<BlockPageDocumentDraft | null>(null);
  const [etag, setEtag] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<unknown>(null);

  useEffect(() => {
    if (!query.data) return;
    const next = blockPageDocumentDraftFrom(query.data.document);
    setDraft(next);
    setServer(next);
    setEtag(query.data.etag);
    setSaveError(null);
  }, [query.data]);

  const validation = draft ? validateBlockPageDocumentDraft(draft) : null;
  const dirty = Boolean(
    draft
    && server
    && blockPageDraftFingerprint(draft) !== blockPageDraftFingerprint(server),
  );
  const saveProblem = saveError ? toProblem(saveError) : null;
  const saving = action.busy === 'save';

  const save = async () => {
    if (!draft || !validation) return;
    if (!validation.valid) {
      toast.error('配置校验未通过', new Error('请先修正标红的页面配置后再保存。'));
      return;
    }
    if (!etag) {
      toast.error('保存拦截页面失败', new Error('配置尚未加载完成，请重新加载后再试。'));
      return;
    }
    await action.run('save', async () => {
      try {
        const saved = await client.updateBlockPage(validation.value, etag);
        const next = blockPageDocumentDraftFrom(saved.document);
        setDraft(next);
        setServer(next);
        setEtag(saved.etag);
        setSaveError(null);
        toast.success('拦截页面已保存并生效');
      } catch (error) {
        setSaveError(error);
        toast.error('保存拦截页面失败', error);
        throw error;
      }
    });
  };

  const reload = () => {
    setSaveError(null);
    setDraft(null);
    query.reload();
  };

  if (query.loading && !query.data && !draft) {
    return (
      <div className="page">
        <div className="page-head">
          <div>
            <p className="eyebrow">拦截页面</p>
            <h1 className="page-title">拦截页面</h1>
            <p className="page-subtitle">配置 WAF 阻断、封禁与 CC 限速响应页面。</p>
          </div>
        </div>
        <Panel><LoadingBlock rows={8} label="正在加载拦截页面配置" /></Panel>
      </div>
    );
  }

  if (query.error && !query.data && !draft) {
    return (
      <div className="page">
        <div className="page-head">
          <div>
            <p className="eyebrow">拦截页面</p>
            <h1 className="page-title">拦截页面</h1>
            <p className="page-subtitle">配置 WAF 阻断、封禁与 CC 限速响应页面。</p>
          </div>
        </div>
        <Panel><ErrorState error={query.error} onRetry={reload} /></Panel>
      </div>
    );
  }

  const currentDraft = draft ?? emptyBlockPageDocumentDraft();
  const currentValidation = validation ?? validateBlockPageDocumentDraft(currentDraft);

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <p className="eyebrow">拦截页面</p>
          <h1 className="page-title">拦截页面</h1>
          <p className="page-subtitle">
            管理全局默认拦截页、封禁页与 CC 限速页；站点可在站点配置中独立覆盖。
            页面为静态 HTML，不反射请求数据，默认启用严格 CSP。
          </p>
        </div>
        <div className="actions">
          <button
            type="button"
            className="button"
            onClick={reload}
            disabled={saving}
          >
            <RotateCw size={14} /> 重新加载
          </button>
          <button
            type="button"
            className="button primary"
            onClick={() => void save()}
            disabled={saving || !draft || !currentValidation.valid || !dirty}
          >
            {saving && <span className="spinner" aria-hidden="true" />}
            <Save size={15} /> {saving ? '保存中…' : '保存并生效'}
          </button>
        </div>
      </div>

      <div className="stack gap-16">
        {saveProblem && (
          <InlineNote tone="danger">
            <div className="stack gap-10">
              <span>
                <strong>保存失败：</strong>
                {saveProblem.detail || saveProblem.title}
              </span>
              {(saveProblem.status === 412 || saveProblem.status === 428) && (
                <div>
                  <button type="button" className="button small" onClick={reload}>
                    重新加载最新配置
                  </button>
                </div>
              )}
            </div>
          </InlineNote>
        )}
        {draft && !dirty && !saving && (
          <InlineNote tone="ok">当前页面配置与已保存版本一致。</InlineNote>
        )}
        {draft && dirty && (
          <InlineNote tone="warn">有未保存的更改；保存后立即校验并生效。</InlineNote>
        )}
        <Panel
          title="全局默认拦截页面"
          subtitle="未启用或未配置的场景回退到 NGINX 默认错误页；站点自定义覆盖独立生效。"
        >
          <div className="panel-body">
            <BlockPageEditor
              scope="global"
              enabled={currentDraft.enabled}
              pages={currentDraft.pages}
              errors={currentValidation.errors}
              generalError={currentValidation.generalError}
              disabled={saving}
              onEnabledChange={(enabled) =>
                setDraft((current) => ({
                  ...(current ?? emptyBlockPageDocumentDraft()),
                  enabled,
                }))
              }
              onPagesChange={(pages) =>
                setDraft((current) => ({
                  ...(current ?? emptyBlockPageDocumentDraft()),
                  pages,
                }))
              }
            />
          </div>
        </Panel>
      </div>
    </div>
  );
}
