import { useState } from 'react';
import type { BlockPageScene } from '../api/types';
import {
  BLOCK_PAGE_MAX_BYTES,
  BLOCK_PAGE_SCENES,
  blockPageByteLength,
  blockPagePreviewDocument,
  defaultBlockPagePages,
  defaultBlockPageTemplate,
  normalizeBlockPageHTML,
  type BlockPagePagesDraft,
} from '../lib/blockPage';
import { Field, InlineNote, Tag, Toggle, fieldClass } from './ui';

export interface BlockPageEditorProps {
  scope: 'global' | 'site';
  pages: BlockPagePagesDraft;
  enabled?: boolean;
  mode?: 'inherit' | 'custom';
  errors?: Partial<Record<BlockPageScene, string>>;
  generalError?: string;
  disabled?: boolean;
  onPagesChange: (pages: BlockPagePagesDraft) => void;
  onEnabledChange?: (enabled: boolean) => void;
  onModeChange?: (mode: 'inherit' | 'custom') => void;
}

export function BlockPageEditor({
  scope,
  pages,
  enabled = true,
  mode = 'custom',
  errors = {},
  generalError,
  disabled = false,
  onPagesChange,
  onEnabledChange,
  onModeChange,
}: BlockPageEditorProps) {
  const [activeScene, setActiveScene] = useState<BlockPageScene>('default');
  const sceneMeta = BLOCK_PAGE_SCENES.find((scene) => scene.id === activeScene)
    ?? BLOCK_PAGE_SCENES[0];
  const html = pages[activeScene];
  const normalized = normalizeBlockPageHTML(html);
  const bytes = blockPageByteLength(normalized);
  const editorVisible = scope === 'global' || mode === 'custom';

  const updateScene = (value: string) => {
    onPagesChange({ ...pages, [activeScene]: value });
  };

  const insertTemplate = () => {
    if (
      html.trim()
      && !window.confirm('当前场景已有内容，确定用默认模板覆盖吗？')
    ) {
      return;
    }
    updateScene(defaultBlockPageTemplate(activeScene));
  };

  const insertAllTemplates = () => {
    const hasContent = Object.values(pages).some((value) => value.trim());
    if (
      hasContent
      && !window.confirm('确定用默认拦截页、封禁页和 CC 限速页模板覆盖当前内容吗？')
    ) {
      return;
    }
    onPagesChange(defaultBlockPagePages());
  };

  return (
    <div className="stack gap-16">
      <div className="stack gap-10">
        {scope === 'global' ? (
          <Toggle
            checked={enabled}
            disabled={disabled}
            onChange={(checked) => onEnabledChange?.(checked)}
            label="启用自定义拦截页面"
            description="关闭后全局页面回退 NGINX 默认错误页；已填写的页面内容仍会保留，重新启用后生效。站点自定义覆盖不受全局开关影响。"
          />
        ) : (
          <Field
            label="覆盖方式"
            htmlFor="site-block-page-mode"
            hint="站点自定义只回退到本站点的默认拦截页，不回退全局封禁页或 CC 页。"
          >
            <select
              id="site-block-page-mode"
              className="select"
              value={mode}
              disabled={disabled}
              onChange={(event) => onModeChange?.(event.target.value as 'inherit' | 'custom')}
            >
              <option value="inherit">继承全局拦截页面</option>
              <option value="custom">自定义本站点页面</option>
            </select>
          </Field>
        )}

        <InlineNote tone="info">
          页面作为静态 HTML 返回，状态码保持 WAF 决策结果（403/429/413 等；444 关闭连接，
          494..497 按 NGINX 语义返回 400）。不注入请求参数、IP、规则命中原文。
          默认 CSP 禁止脚本、表单和外链资源，仅允许内联样式与 <code>data:</code> 图片。
        </InlineNote>
      </div>

      {!editorVisible && (
        <InlineNote tone="info">
          当前站点继承全局拦截页面配置；切换为“自定义本站点”后可为本站点单独设置页面。
        </InlineNote>
      )}

      {editorVisible && (
        <>
          <div
            className="tab-bar"
            role="tablist"
            aria-label={scope === 'global' ? '全局拦截页面场景' : '站点拦截页面场景'}
          >
            {BLOCK_PAGE_SCENES.map((scene) => {
              const hasContent = normalizeBlockPageHTML(pages[scene.id]) !== '';
              return (
                <button
                  key={scene.id}
                  type="button"
                  role="tab"
                  aria-selected={activeScene === scene.id}
                  className={`tab ${activeScene === scene.id ? 'active' : ''}`}
                  onClick={() => setActiveScene(scene.id)}
                >
                  {scene.tabLabel}
                  {errors[scene.id] && <Tag tone="danger">需修正</Tag>}
                  {!hasContent && scene.id !== 'default' && (
                    <Tag tone="neutral">回退默认</Tag>
                  )}
                </button>
              );
            })}
          </div>

          <div role="tabpanel" aria-label={sceneMeta.label} className="stack gap-12">
            <div>
              <div className="form-section-title">{sceneMeta.label}</div>
              <span className="micro muted">{sceneMeta.description}</span>
            </div>
            {activeScene === 'default' && (
              <InlineNote tone="info">
                {scope === 'global'
                  ? '启用时必须填写默认拦截页；未启用的封禁页/CC 页会回退到此页面。'
                  : '站点自定义模式下默认拦截页必填；封禁页/CC 页留空时回退到本站点默认拦截页。'}
              </InlineNote>
            )}
            {generalError && <InlineNote tone="danger">{generalError}</InlineNote>}
            <Field
              label={sceneMeta.label}
              htmlFor={`block-page-${scope}-${activeScene}`}
              error={errors[activeScene]}
              hint={`${bytes} / ${BLOCK_PAGE_MAX_BYTES} 字节（按统一换行并去除首尾空白后计算）`}
            >
              <textarea
                id={`block-page-${scope}-${activeScene}`}
                className={fieldClass('textarea mono', errors[activeScene])}
                rows={12}
                spellCheck={false}
                disabled={disabled}
                value={html}
                placeholder="输入完整 HTML 或 HTML 片段，例如 <h1>访问被拒绝</h1>"
                onChange={(event) => updateScene(event.target.value)}
              />
            </Field>
            <div className="actions">
              <button
                type="button"
                className="button small"
                disabled={disabled}
                onClick={insertTemplate}
              >
                插入默认模板
              </button>
              <button
                type="button"
                className="button small"
                disabled={disabled}
                onClick={insertAllTemplates}
              >
                填入全部默认模板
              </button>
            </div>
          </div>

          <section className="stack gap-10" aria-label="拦截页面实时预览">
            <div className="form-section-title">实时预览</div>
            {normalized ? (
              <iframe
                title={`${sceneMeta.tabLabel}预览`}
                className="block-page-preview"
                sandbox=""
                srcDoc={blockPagePreviewDocument(normalized)}
              />
            ) : (
              <InlineNote tone="info">
                填写 HTML 后在此预览；预览在沙箱 iframe 中运行，不会在控制台主文档执行。
              </InlineNote>
            )}
          </section>
        </>
      )}
    </div>
  );
}
