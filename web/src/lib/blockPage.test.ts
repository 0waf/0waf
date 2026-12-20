import { describe, expect, it } from 'vitest';
import {
  BLOCK_PAGE_CSP,
  BLOCK_PAGE_MAX_BYTES,
  blockPageByteLength,
  blockPageDocumentDraftFrom,
  blockPageDraftFingerprint,
  blockPageOverrideDraftFrom,
  blockPagePreviewDocument,
  defaultBlockPagePages,
  defaultBlockPageTemplate,
  emptyBlockPageDocumentDraft,
  emptyBlockPageOverrideDraft,
  normalizeBlockPageHTML,
  validateBlockPageDocumentDraft,
  validateBlockPageOverrideDraft,
} from './blockPage';
import { validateSiteConfigForm, defaultSiteConfigForm } from './siteConfig';

describe('block page validation', () => {
  it('normalizes line endings and counts UTF-8 bytes', () => {
    const html = '  <h1>访问被拦截</h1>\r\n<p>请稍后重试</p>  ';
    expect(normalizeBlockPageHTML(html)).toBe('<h1>访问被拦截</h1>\n<p>请稍后重试</p>');
    expect(blockPageByteLength('<h1>访问被拦截</h1>')).toBeGreaterThan(
      '<h1>访问被拦截</h1>'.length,
    );
  });

  it('requires a default page when globally enabled but preserves pages when disabled', () => {
    const disabled = validateBlockPageDocumentDraft({
      enabled: false,
      pages: { default: '<h1>kept</h1>', ban: '', cc: '' },
    });
    expect(disabled.valid).toBe(true);
    expect(disabled.value).toEqual({
      schema_version: 1,
      enabled: false,
      pages: { default: { html: '<h1>kept</h1>' } },
    });

    const enabled = validateBlockPageDocumentDraft({
      enabled: true,
      pages: { default: '', ban: '<h1>ban</h1>', cc: '' },
    });
    expect(enabled.valid).toBe(false);
    expect(enabled.errors.default).toContain('请输入页面 HTML 内容');
  });

  it('rejects pages above 32 KiB and totals above 96 KiB', () => {
    const tooLarge = 'x'.repeat(BLOCK_PAGE_MAX_BYTES + 1);
    const one = validateBlockPageDocumentDraft({
      enabled: true,
      pages: { default: tooLarge, ban: '', cc: '' },
    });
    expect(one.valid).toBe(false);
    expect(one.errors.default).toContain('32768');

    const perPage = 'x'.repeat(32 * 1024);
    const pageWithTags = `${perPage}`;
    const three = validateBlockPageDocumentDraft({
      enabled: true,
      pages: { default: pageWithTags, ban: pageWithTags, cc: pageWithTags },
    });
    expect(three.totalBytes).toBe(96 * 1024);
    expect(three.valid).toBe(true);

    const tooMany = validateBlockPageDocumentDraft({
      enabled: true,
      pages: {
        default: 'x'.repeat(32 * 1024),
        ban: 'y'.repeat(32 * 1024),
        cc: 'z'.repeat(32 * 1024 + 1),
      },
    });
    expect(tooMany.valid).toBe(false);
  });

  it('validates site overrides with mode-specific fallback rules', () => {
    const inherit = validateBlockPageOverrideDraft({
      mode: 'inherit',
      pages: { default: '', ban: '', cc: '' },
    });
    expect(inherit.valid).toBe(true);
    expect(inherit.value).toEqual({ mode: 'inherit', pages: {} });

    const missingDefault = validateBlockPageOverrideDraft({
      mode: 'custom',
      pages: { default: '', ban: '<h1>ban</h1>', cc: '' },
    });
    expect(missingDefault.valid).toBe(false);
    expect(missingDefault.errors.default).toBeTruthy();

    const custom = validateBlockPageOverrideDraft({
      mode: 'custom',
      pages: { default: '<h1>site</h1>', ban: '', cc: '' },
    });
    expect(custom.valid).toBe(true);
    expect(custom.value).toEqual({
      mode: 'custom',
      pages: { default: { html: '<h1>site</h1>' } },
    });
  });

  it('keeps inherit drafts out of the fingerprint and round-trips server docs', () => {
    const inherit = emptyBlockPageOverrideDraft();
    expect(blockPageDraftFingerprint(emptyBlockPageDocumentDraft())).toContain(
      '"enabled":false',
    );
    expect(blockPageOverrideDraftFrom({ mode: 'inherit' })).toEqual(inherit);
    expect(
      blockPageDocumentDraftFrom({
        schema_version: 1,
        enabled: true,
        pages: { default: { html: '<h1>d</h1>' } },
      }).pages.default,
    ).toBe('<h1>d</h1>');
  });

  it('injects a restrictive CSP into the preview document and provides templates', () => {
    const preview = blockPagePreviewDocument('<h1>blocked</h1>');
    expect(preview).toContain(`http-equiv="Content-Security-Policy"`);
    expect(preview).toContain(BLOCK_PAGE_CSP);
    expect(preview).toContain('<h1>blocked</h1>');
    const withHead = blockPagePreviewDocument(
      '<!doctype html><html><head><title>x</title></head><body>x</body></html>',
    );
    expect(withHead).toContain(`<head><meta http-equiv="Content-Security-Policy"`);
    expect(defaultBlockPageTemplate('default')).toContain('请求已被拦截');
    expect(defaultBlockPageTemplate('ban')).toContain('访问已被暂时限制');
    expect(defaultBlockPageTemplate('cc')).toContain('访问过于频繁');
  });

  it('ships a self-contained default page set for all three scenes', () => {
    const pages = defaultBlockPagePages();
    expect(Object.keys(pages).sort()).toEqual(['ban', 'cc', 'default']);
    for (const [scene, html] of Object.entries(pages)) {
      expect(normalizeBlockPageHTML(html)).toBe(html);
      expect(blockPageByteLength(html)).toBeLessThanOrEqual(BLOCK_PAGE_MAX_BYTES);
      expect(html).toContain('<style>');
      expect(html).not.toContain('<script');
      expect(html).not.toContain('http://');
      expect(html).not.toContain('https://');
      expect(html).not.toContain('<link');
      expect(html).not.toContain('<form');
      expect(html).toMatch(/lang="zh-CN"/);
      expect(html).toContain(`class="note"`);
      expect(scene.length).toBeGreaterThan(0);
    }
    const totalBytes = Object.values(pages).reduce(
      (sum, html) => sum + blockPageByteLength(html),
      0,
    );
    expect(totalBytes).toBeLessThanOrEqual(96 * 1024);
  });

  it('includes normalized block_page in site form validation', () => {
    const form = defaultSiteConfigForm([], undefined);
    form.name = 'bp.example';
    form.host = 'bp.example';
    form.listener_ids = ['listener_a'];
    form.upstream.servers[0].address = '127.0.0.1:9000';
    form.block_page = {
      mode: 'custom',
      pages: { default: '  <h1>site blocked</h1>\r\n', ban: '', cc: '' },
    };
    const validation = validateSiteConfigForm(form, [{
      id: 'listener_a',
      bind_address: '127.0.0.1',
      port: 18080,
      protocol: 'http',
      http2: false,
      created_at: '',
      updated_at: '',
    }]);
    expect(validation.valid).toBe(true);
    expect(validation.input?.block_page).toEqual({
      mode: 'custom',
      pages: { default: { html: '<h1>site blocked</h1>' } },
    });
  });
});
