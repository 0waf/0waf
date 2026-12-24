import { describe, expect, it } from 'vitest';
import type { Listener, SiteDetail } from '../api/types';
import { defaultPolicyDocument } from './policy';
import {
  defaultSiteConfigForm,
  emptyRequestHeaderDraft,
  siteConfigFormFromDetail,
  validateSiteConfigForm,
} from './siteConfig';

const listener: Listener = {
  id: 'listener_http',
  bind_address: '127.0.0.1',
  port: 18080,
  protocol: 'http',
  http2: false,
  created_at: '2026-12-15T09:00:00Z',
  updated_at: '2026-12-15T09:00:00Z',
};

function validForm() {
  const form = defaultSiteConfigForm([listener]);
  return {
    ...form,
    name: 'shop.example',
    host: 'shop.example',
    upstream: {
      ...form.upstream,
      servers: form.upstream.servers.map((server) => ({
        ...server,
        address: '127.0.0.1:9000',
      })),
    },
  };
}

describe('siteConfig request headers and body limit', () => {
  it('provides default request headers and client_max_body_size for new sites', () => {
    const form = defaultSiteConfigForm([listener]);
    expect(form.request_headers.map(({ name, value }) => ({ name, value }))).toEqual([
      { name: 'X-Real-IP', value: '$remote_addr' },
      { name: 'X-Forwarded-For', value: '$remote_addr' },
      { name: 'X-Forwarded-Proto', value: '$scheme' },
    ]);
    expect(form.client_max_body_size).toBe('16777216');

    const validation = validateSiteConfigForm(validForm(), [listener]);
    expect(validation.valid).toBe(true);
    expect(validation.input?.request_headers).toEqual([
      { name: 'X-Real-IP', value: '$remote_addr' },
      { name: 'X-Forwarded-For', value: '$remote_addr' },
      { name: 'X-Forwarded-Proto', value: '$scheme' },
    ]);
    expect(validation.input?.client_max_body_size).toBe(16777216);
  });

  it('validates request header names, reserved names, duplicates, and values', () => {
    const reserved = validForm();
    reserved.request_headers = [emptyRequestHeaderDraft({ name: 'Host', value: 'evil.example' })];
    let validation = validateSiteConfigForm(reserved, [listener]);
    expect(validation.valid).toBe(false);
    expect(validation.requestHeaderErrors[reserved.request_headers[0].key].name)
      .toContain('保留');

    const duplicate = validForm();
    duplicate.request_headers = [
      emptyRequestHeaderDraft({ name: 'X-Test', value: 'a' }),
      emptyRequestHeaderDraft({ name: 'x-test', value: 'b' }),
    ];
    validation = validateSiteConfigForm(duplicate, [listener]);
    expect(validation.valid).toBe(false);
    for (const header of duplicate.request_headers) {
      expect(validation.requestHeaderErrors[header.key].name).toContain('重复');
    }

    const controlValue = validForm();
    controlValue.request_headers = [
      emptyRequestHeaderDraft({ name: 'X-Test', value: 'a\nb' }),
    ];
    validation = validateSiteConfigForm(controlValue, [listener]);
    expect(validation.valid).toBe(false);
    expect(validation.requestHeaderErrors[controlValue.request_headers[0].key].value)
      .toContain('控制字符');
  });

  it('allows client_max_body_size 0 and empty request headers, and rejects invalid sizes', () => {
    const form = validForm();
    form.request_headers = [];
    form.client_max_body_size = '0';
    let validation = validateSiteConfigForm(form, [listener]);
    expect(validation.valid).toBe(true);
    expect(validation.input?.request_headers).toEqual([]);
    expect(validation.input?.client_max_body_size).toBe(0);

    form.client_max_body_size = '-1';
    validation = validateSiteConfigForm(form, [listener]);
    expect(validation.valid).toBe(false);
    expect(validation.clientMaxBodySizeError).toBeTruthy();

    form.client_max_body_size = '1073741825';
    validation = validateSiteConfigForm(form, [listener]);
    expect(validation.valid).toBe(false);
    expect(validation.clientMaxBodySizeError).toBeTruthy();

    form.client_max_body_size = '1.5';
    validation = validateSiteConfigForm(form, [listener]);
    expect(validation.valid).toBe(false);
    expect(validation.clientMaxBodySizeError).toBeTruthy();
  });

  it('falls back to effective defaults when loading a detail without the new fields', () => {
    const detail: SiteDetail = {
      id: 'site_shop',
      name: 'shop.example',
      active_revision: 2,
      config_sha256: 'a'.repeat(64),
      mode: 'observe',
      fail_mode: 'open',
      block_level: 'medium',
      created_at: '2026-12-15T09:00:00Z',
      updated_at: '2026-12-15T10:00:00Z',
      listener_ids: ['listener_http'],
      host: 'shop.example',
      upstream: {
        algorithm: 'round_robin',
        servers: [{ address: '127.0.0.1:9000', weight: 100, enabled: true }],
      },
      policy: defaultPolicyDocument(),
    };
    const form = siteConfigFormFromDetail(detail);
    expect(form.request_headers).toHaveLength(3);
    expect(form.client_max_body_size).toBe('16777216');

    const explicit: SiteDetail = {
      ...detail,
      request_headers: [],
      client_max_body_size: 0,
    };
    const explicitForm = siteConfigFormFromDetail(explicit);
    expect(explicitForm.request_headers).toEqual([]);
    expect(explicitForm.client_max_body_size).toBe('0');
  });
});
