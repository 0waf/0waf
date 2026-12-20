import type {
  BlockPageDocument,
  BlockPageOverride,
  BlockPagePages,
  BlockPageScene,
} from '../api/types';
import { stableStringify } from './policy';

export const BLOCK_PAGE_MAX_BYTES = 32 * 1024;
export const BLOCK_PAGE_MAX_TOTAL_BYTES = 96 * 1024;

export const BLOCK_PAGE_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'";

export interface BlockPageSceneMeta {
  id: BlockPageScene;
  label: string;
  tabLabel: string;
  description: string;
}

export const BLOCK_PAGE_SCENES: BlockPageSceneMeta[] = [
  {
    id: 'default',
    label: '默认拦截页 HTML',
    tabLabel: '拦截页',
    description: 'WAF 规则、GeoIP、HTTP 限制等通用拦截场景使用此页面。',
  },
  {
    id: 'ban',
    label: '封禁页 HTML',
    tabLabel: '封禁页',
    description: '手动封禁与自动封禁命中时使用；留空时回退默认拦截页。',
  },
  {
    id: 'cc',
    label: 'CC 限速页 HTML',
    tabLabel: 'CC 限速页',
    description: 'CC 限速命中时使用；留空时回退默认拦截页。',
  },
];

export interface BlockPagePagesDraft {
  default: string;
  ban: string;
  cc: string;
}

export interface BlockPageDocumentDraft {
  enabled: boolean;
  pages: BlockPagePagesDraft;
}

export interface BlockPageOverrideDraft {
  mode: 'inherit' | 'custom';
  pages: BlockPagePagesDraft;
}

export interface BlockPageDraftValidation<T> {
  valid: boolean;
  errors: Partial<Record<BlockPageScene, string>>;
  generalError?: string;
  totalBytes: number;
  value: T;
}

export function emptyBlockPagePagesDraft(): BlockPagePagesDraft {
  return { default: '', ban: '', cc: '' };
}

export function emptyBlockPageDocumentDraft(): BlockPageDocumentDraft {
  return { enabled: false, pages: emptyBlockPagePagesDraft() };
}

export function emptyBlockPageOverrideDraft(): BlockPageOverrideDraft {
  return { mode: 'inherit', pages: emptyBlockPagePagesDraft() };
}

function pagesDraftFrom(pages?: BlockPagePages): BlockPagePagesDraft {
  return {
    default: pages?.default?.html ?? '',
    ban: pages?.ban?.html ?? '',
    cc: pages?.cc?.html ?? '',
  };
}

export function blockPageDocumentDraftFrom(
  document?: BlockPageDocument | null,
): BlockPageDocumentDraft {
  if (!document) return emptyBlockPageDocumentDraft();
  return {
    enabled: Boolean(document.enabled),
    pages: pagesDraftFrom(document.pages),
  };
}

export function blockPageOverrideDraftFrom(
  override?: BlockPageOverride | null,
): BlockPageOverrideDraft {
  if (!override || override.mode !== 'custom') {
    return emptyBlockPageOverrideDraft();
  }
  return {
    mode: 'custom',
    pages: pagesDraftFrom(override.pages),
  };
}

export function normalizeBlockPageHTML(value: string): string {
  return value.replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim();
}

const encoder = new TextEncoder();

export function blockPageByteLength(value: string): number {
  return encoder.encode(value).length;
}

export function blockPageSceneError(
  html: string,
  required: boolean,
): string | undefined {
  const normalized = normalizeBlockPageHTML(html);
  if (!normalized) {
    return required ? '请输入页面 HTML 内容。' : undefined;
  }
  for (let index = 0; index < normalized.length; index += 1) {
    const code = normalized.charCodeAt(index);
    if (code === 0x0a || code === 0x09) continue;
    if (code < 0x20 || code === 0x7f) {
      return `内容包含非法控制字符 0x${code.toString(16).padStart(2, '0')}。`;
    }
  }
  const bytes = blockPageByteLength(normalized);
  if (bytes > BLOCK_PAGE_MAX_BYTES) {
    return `页面内容为 ${bytes} 字节，超过 ${BLOCK_PAGE_MAX_BYTES} 字节（32 KiB）上限。`;
  }
  return undefined;
}

function normalizedPagesFromDraft(
  pages: BlockPagePagesDraft,
  errors: Partial<Record<BlockPageScene, string>>,
  includeEmpty: boolean,
): BlockPagePages {
  const out: BlockPagePages = {};
  for (const scene of BLOCK_PAGE_SCENES) {
    if (errors[scene.id]) continue;
    const html = normalizeBlockPageHTML(pages[scene.id]);
    if (html || includeEmpty) {
      out[scene.id] = { html };
    }
  }
  return out;
}

function validatePagesDraft(
  pages: BlockPagePagesDraft,
  requireDefault: boolean,
  checkAll: boolean,
): {
  errors: Partial<Record<BlockPageScene, string>>;
  generalError?: string;
  totalBytes: number;
  normalized: BlockPagePages;
} {
  const errors: Partial<Record<BlockPageScene, string>> = {};
  let totalBytes = 0;
  for (const scene of BLOCK_PAGE_SCENES) {
    const required = scene.id === 'default' && requireDefault;
    if (!checkAll && scene.id !== 'default' && !pages[scene.id]) {
      continue;
    }
    const error = blockPageSceneError(pages[scene.id], required);
    if (error) {
      errors[scene.id] = error;
      continue;
    }
    totalBytes += blockPageByteLength(normalizeBlockPageHTML(pages[scene.id]));
  }
  let generalError: string | undefined;
  if (totalBytes > BLOCK_PAGE_MAX_TOTAL_BYTES) {
    generalError = `三个场景页面合计 ${totalBytes} 字节，超过 ${BLOCK_PAGE_MAX_TOTAL_BYTES} 字节（96 KiB）上限。`;
  }
  const normalized = normalizedPagesFromDraft(pages, errors, false);
  return { errors, generalError, totalBytes, normalized };
}

export function validateBlockPageDocumentDraft(
  draft: BlockPageDocumentDraft,
): BlockPageDraftValidation<BlockPageDocument> {
  const { errors, generalError, totalBytes, normalized } = validatePagesDraft(
    draft.pages,
    draft.enabled,
    true,
  );
  const value: BlockPageDocument = {
    schema_version: 1,
    enabled: draft.enabled,
    pages: normalized,
  };
  const valid =
    Object.keys(errors).length === 0 && generalError === undefined;
  return { valid, errors, generalError, totalBytes, value };
}

export function validateBlockPageOverrideDraft(
  draft: BlockPageOverrideDraft,
): BlockPageDraftValidation<BlockPageOverride> {
  if (draft.mode === 'inherit') {
    return {
      valid: true,
      errors: {},
      totalBytes: 0,
      value: { mode: 'inherit', pages: {} },
    };
  }
  const { errors, generalError, totalBytes, normalized } = validatePagesDraft(
    draft.pages,
    true,
    true,
  );
  const value: BlockPageOverride = {
    mode: 'custom',
    pages: normalized,
  };
  const valid =
    Object.keys(errors).length === 0 && generalError === undefined;
  return { valid, errors, generalError, totalBytes, value };
}

export function blockPageOverrideFingerprint(
  draft: BlockPageOverrideDraft,
): unknown {
  if (draft.mode === 'inherit') {
    return { mode: 'inherit' };
  }
  const normalized = validateBlockPageOverrideDraft(draft).value;
  return { mode: normalized.mode, pages: normalized.pages };
}

export function blockPageDraftFingerprint(
  draft: BlockPageDocumentDraft,
): string {
  return stableStringify({
    enabled: draft.enabled,
    pages: {
      default: normalizeBlockPageHTML(draft.pages.default),
      ban: normalizeBlockPageHTML(draft.pages.ban),
      cc: normalizeBlockPageHTML(draft.pages.cc),
    },
  });
}

// Keep these built-in templates in sync with
// internal/blockpage/templates/{default,ban,cc}.html.
const DEFAULT_BLOCK_PAGE_TEMPLATES: Record<BlockPageScene, string> = {
  default: `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>请求已被拦截</title>
<style>
:root{color-scheme:light dark;--bg:#f5f7fb;--card:#fff;--text:#172033;--muted:#5d687a;--line:#e3e8f1;--accent:#3f5bd9;--accent-soft:#edf1ff;--accent-ring:rgba(63,91,217,.16);--shadow:0 24px 64px rgba(23,32,51,.12);}
@media (prefers-color-scheme:dark){:root{--bg:#0e131c;--card:#161e2b;--text:#eef2f8;--muted:#98a4b8;--line:#273247;--accent:#8fa3ff;--accent-soft:rgba(143,163,255,.14);--accent-ring:rgba(143,163,255,.22);--shadow:0 24px 64px rgba(0,0,0,.4);}}
*{box-sizing:border-box}
html,body{min-height:100%}
body{margin:0;min-height:100vh;min-height:100dvh;display:grid;place-items:center;padding:24px;background:radial-gradient(circle at 50% 0,var(--accent-ring),transparent 46%),var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;line-height:1.65;}
.card{width:min(540px,100%);padding:40px 36px;text-align:center;background:var(--card);border:1px solid var(--line);border-radius:20px;box-shadow:var(--shadow);}
.badge{width:64px;height:64px;margin:0 auto 22px;display:grid;place-items:center;border-radius:18px;background:var(--accent-soft);color:var(--accent);}
.badge svg{width:32px;height:32px;display:block}
.eyebrow{margin:0 0 8px;font-size:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--accent);}
h1{margin:0 0 14px;font-size:clamp(24px,5vw,30px);line-height:1.3;letter-spacing:-.01em;}
p{margin:0;color:var(--muted);font-size:15px;}
.note{margin-top:26px;padding-top:20px;border-top:1px solid var(--line);font-size:13px;}
@media (max-width:480px){.card{padding:32px 22px;border-radius:16px}.badge{width:56px;height:56px;margin-bottom:18px}}
</style>
</head>
<body>
<main class="card">
<div class="badge" aria-hidden="true">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.6-2.9 8.3-7 10-4.1-1.7-7-5.4-7-10V6l7-3z"/><path d="M9.5 9.5l5 5M14.5 9.5l-5 5"/></svg>
</div>
<p class="eyebrow">Access Blocked</p>
<h1>请求已被拦截</h1>
<p>您的访问触发了网站安全防护策略，已被暂时阻止。</p>
<p class="note">请检查请求内容后重试；如果这是正常访问，请联系网站管理员。</p>
</main>
</body>
</html>`,
  ban: `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>访问已被暂时限制</title>
<style>
:root{color-scheme:light dark;--bg:#f7f6f8;--card:#fff;--text:#1c1a20;--muted:#665f6b;--line:#e9e3e9;--accent:#d9485f;--accent-soft:#fdecef;--accent-ring:rgba(217,72,95,.16);--shadow:0 24px 64px rgba(28,26,32,.12);}
@media (prefers-color-scheme:dark){:root{--bg:#150f13;--card:#1e161c;--text:#f4eef2;--muted:#a89ba5;--line:#332830;--accent:#ff8395;--accent-soft:rgba(255,131,149,.14);--accent-ring:rgba(255,131,149,.22);--shadow:0 24px 64px rgba(0,0,0,.42);}}
*{box-sizing:border-box}
html,body{min-height:100%}
body{margin:0;min-height:100vh;min-height:100dvh;display:grid;place-items:center;padding:24px;background:radial-gradient(circle at 50% 0,var(--accent-ring),transparent 46%),var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;line-height:1.65;}
.card{width:min(540px,100%);padding:40px 36px;text-align:center;background:var(--card);border:1px solid var(--line);border-radius:20px;box-shadow:var(--shadow);}
.badge{width:64px;height:64px;margin:0 auto 22px;display:grid;place-items:center;border-radius:18px;background:var(--accent-soft);color:var(--accent);}
.badge svg{width:32px;height:32px;display:block}
.eyebrow{margin:0 0 8px;font-size:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--accent);}
h1{margin:0 0 14px;font-size:clamp(24px,5vw,30px);line-height:1.3;letter-spacing:-.01em;}
p{margin:0;color:var(--muted);font-size:15px;}
.note{margin-top:26px;padding-top:20px;border-top:1px solid var(--line);font-size:13px;}
@media (max-width:480px){.card{padding:32px 22px;border-radius:16px}.badge{width:56px;height:56px;margin-bottom:18px}}
</style>
</head>
<body>
<main class="card">
<div class="badge" aria-hidden="true">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M5.7 5.7l12.6 12.6"/></svg>
</div>
<p class="eyebrow">Access Restricted</p>
<h1>访问已被暂时限制</h1>
<p>检测到异常访问行为，当前网络地址已被暂时禁止访问。</p>
<p class="note">限制到期后会自动恢复；如有疑问，请联系网站管理员。</p>
</main>
</body>
</html>`,
  cc: `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>访问过于频繁</title>
<style>
:root{color-scheme:light dark;--bg:#f8f7f4;--card:#fff;--text:#211e18;--muted:#6d6557;--line:#eae4d8;--accent:#b26a00;--accent-soft:#fff4e2;--accent-ring:rgba(178,106,0,.16);--shadow:0 24px 64px rgba(33,30,24,.12);}
@media (prefers-color-scheme:dark){:root{--bg:#16130d;--card:#201c14;--text:#f5f0e6;--muted:#aea38f;--line:#352e21;--accent:#f6b64a;--accent-soft:rgba(246,182,74,.14);--accent-ring:rgba(246,182,74,.22);--shadow:0 24px 64px rgba(0,0,0,.42);}}
*{box-sizing:border-box}
html,body{min-height:100%}
body{margin:0;min-height:100vh;min-height:100dvh;display:grid;place-items:center;padding:24px;background:radial-gradient(circle at 50% 0,var(--accent-ring),transparent 46%),var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;line-height:1.65;}
.card{width:min(540px,100%);padding:40px 36px;text-align:center;background:var(--card);border:1px solid var(--line);border-radius:20px;box-shadow:var(--shadow);}
.badge{width:64px;height:64px;margin:0 auto 22px;display:grid;place-items:center;border-radius:18px;background:var(--accent-soft);color:var(--accent);}
.badge svg{width:32px;height:32px;display:block}
.eyebrow{margin:0 0 8px;font-size:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--accent);}
h1{margin:0 0 14px;font-size:clamp(24px,5vw,30px);line-height:1.3;letter-spacing:-.01em;}
p{margin:0;color:var(--muted);font-size:15px;}
.note{margin-top:26px;padding-top:20px;border-top:1px solid var(--line);font-size:13px;}
@media (max-width:480px){.card{padding:32px 22px;border-radius:16px}.badge{width:56px;height:56px;margin-bottom:18px}}
</style>
</head>
<body>
<main class="card">
<div class="badge" aria-hidden="true">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7.5V12l3 1.8"/></svg>
</div>
<p class="eyebrow">Too Many Requests</p>
<h1>访问过于频繁</h1>
<p>短时间内请求次数过多，请稍后再试。</p>
<p class="note">建议稍等片刻后刷新页面，并避免连续快速请求。</p>
</main>
</body>
</html>`,
};

export function defaultBlockPageTemplate(scene: BlockPageScene): string {
  return DEFAULT_BLOCK_PAGE_TEMPLATES[scene];
}

export function defaultBlockPagePages(): BlockPagePagesDraft {
  return {
    default: defaultBlockPageTemplate('default'),
    ban: defaultBlockPageTemplate('ban'),
    cc: defaultBlockPageTemplate('cc'),
  };
}

export function blockPagePreviewDocument(html: string): string {
  const meta = `<meta http-equiv="Content-Security-Policy" content="${BLOCK_PAGE_CSP}">`;
  if (/<head(\s[^>]*)?>/i.test(html)) {
    return html.replace(/<head(\s[^>]*)?>/i, (match) => `${match}${meta}`);
  }
  if (/<html(\s[^>]*)?>/i.test(html)) {
    return html.replace(/<html(\s[^>]*)?>/i, (match) => `${match}<head>${meta}</head>`);
  }
  return `<!doctype html><html><head><meta charset="utf-8">${meta}</head><body>${html}</body></html>`;
}
