import { useCallback, useMemo, useState } from 'react';
import type {
  Listener,
  PolicyDocument,
  SiteRecord,
  VulnWafPolicy,
} from '../api/types';
import type { BlockPageOverrideDraft } from '../lib/blockPage';
import { clonePolicy, type RuleSectionValidation } from '../lib/policy';
import { policySectionInvalidMap } from '../lib/policySections';
import {
  cloneSiteConfigForm,
  defaultSiteConfigForm,
  siteConfigFormFingerprint,
  siteConfigFormFromDetail,
  validateSiteConfigForm,
  type SiteConfigForm,
} from '../lib/siteConfig';

export type BusyAction = 'save' | null;

export function useSiteConfigDraft(isNew: boolean, listeners: Listener[]) {
  const [form, setForm] = useState<SiteConfigForm | null>(null);
  const [serverForm, setServerForm] = useState<SiteConfigForm | null>(null);
  const [etag, setEtag] = useState<string | null>(null);
  const [activeRevision, setActiveRevision] = useState(0);
  const [configSha, setConfigSha] = useState('');
  const [updatedAt, setUpdatedAt] = useState<string | undefined>();
  const [saveError, setSaveError] = useState<unknown>(null);
  const [busy, setBusy] = useState<BusyAction>(null);

  const applySiteRecord = useCallback((record: SiteRecord) => {
    const nextForm = siteConfigFormFromDetail(record);
    setForm(nextForm);
    setServerForm(cloneSiteConfigForm(nextForm));
    setEtag(record.etag);
    setActiveRevision(record.active_revision);
    setConfigSha(record.config_sha256);
    setUpdatedAt(record.updated_at);
    setSaveError(null);
  }, []);

  const initializeNew = useCallback((defaultPolicy?: unknown) => {
    setForm((current) => current ?? defaultSiteConfigForm(listeners, defaultPolicy));
  }, [listeners]);

  const resetNew = useCallback((defaultPolicy?: unknown) => {
    setForm(defaultSiteConfigForm(listeners, defaultPolicy));
    setServerForm(null);
    setEtag(null);
    setActiveRevision(0);
    setConfigSha('');
    setUpdatedAt(undefined);
    setSaveError(null);
  }, [listeners]);

  const updateName = (value: string) => {
    setForm((current) => (current ? { ...current, name: value } : current));
    setSaveError(null);
  };

  const updateForm = (next: SiteConfigForm) => {
    setForm(next);
    setSaveError(null);
  };

  const updatePolicy = (mutate: (next: PolicyDocument) => void) => {
    setForm((current) => {
      if (!current) return current;
      const policy = clonePolicy(current.policy);
      mutate(policy);
      return { ...current, policy };
    });
    setSaveError(null);
  };

  const updateCustomConfig = (value: string) => {
    setForm((current) => (current ? { ...current, custom_config: value } : current));
    setSaveError(null);
  };

  const updateBlockPage = (value: BlockPageOverrideDraft) => {
    setForm((current) => (current ? { ...current, block_page: value } : current));
    setSaveError(null);
  };

  const updateCustomRules = (mutate: (next: VulnWafPolicy) => void) => {
    updatePolicy((next) => mutate(next.waf.vuln));
  };

  const beginSave = () => {
    setBusy('save');
    setSaveError(null);
  };

  const finishSave = (error?: unknown) => {
    setBusy(null);
    if (error !== undefined) {
      setSaveError(error);
    }
  };

  const clearError = () => setSaveError(null);

  const dirty = isNew
    ? Boolean(form)
    : form !== null
      && serverForm !== null
      && siteConfigFormFingerprint(form, true) !== siteConfigFormFingerprint(serverForm, true);
  const validation = useMemo(
    () => (form ? validateSiteConfigForm(form, listeners) : null),
    [form, listeners],
  );
  const editingValidation = useMemo(
    () => validation?.policy ?? null,
    [validation],
  );
  const basicInvalid = Boolean(validation && (
    validation.nameError
    || validation.listenerError
    || validation.hostError
    || validation.upstreamHostError
    || validation.certificateError
    || validation.requestHeadersError
    || Object.keys(validation.requestHeaderErrors).length > 0
    || validation.clientMaxBodySizeError
    || Object.keys(validation.upstreamErrors).length > 0
    || Object.keys(validation.serverErrors).length > 0
  ));
  const policyInvalid = Boolean(validation && !validation.policy.valid);
  const advancedInvalid = Boolean(validation?.customConfigError);
  const blockPageInvalid = Boolean(validation && !validation.blockPage.valid);
  const policySectionInvalid = policySectionInvalidMap(editingValidation);
  const customValidation: RuleSectionValidation = editingValidation?.custom ?? {
    valid: true,
    rowErrors: [],
    generalErrors: [],
  };
  const document = form?.policy ?? null;

  return {
    state: {
      form,
      etag,
      activeRevision,
      configSha,
      updatedAt,
      saveError,
      busy,
      document,
      dirty,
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
      applySiteRecord,
      initializeNew,
      resetNew,
      updateName,
      updateForm,
      updatePolicy,
      updateCustomConfig,
      updateBlockPage,
      updateCustomRules,
      beginSave,
      finishSave,
      clearError,
    },
  };
}
