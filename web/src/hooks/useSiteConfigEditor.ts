import { useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { toProblem } from '../api/client';
import { useApiClient } from '../api/context';
import { friendlySiteError } from '../lib/problemPresentation';
import type { PolicySection } from '../lib/policySections';
import { useToast } from '../state/ToastContext';
import { useSiteConfigDraft } from './useSiteConfigDraft';
import { useSiteConfigQueries } from './useSiteConfigQueries';

export type SiteConfigTab = 'basic' | 'policy' | 'block-page' | 'advanced' | 'history';
export type PolicyConfigTab = PolicySection;

export function useSiteConfigEditor() {
  const { siteId } = useParams();
  const client = useApiClient();
  const navigate = useNavigate();
  const toast = useToast();
  const [deleting, setDeleting] = useState(false);

  const queries = useSiteConfigQueries(siteId);
  const {
    isNew,
    catalogQuery,
    rulePolicyQuery,
    listenersQuery,
    certificatesQuery,
    siteQuery,
    revisionsQuery,
    listeners,
    revisions,
    siteName,
  } = queries;

  const draft = useSiteConfigDraft(isNew, listeners);
  const { state: draftState, validation: draftValidation, actions: draftActions } = draft;
  const validation = draftValidation.validation;
  const {
    form,
    etag,
    saveError,
    dirty,
  } = draftState;
  const {
    applySiteRecord,
    initializeNew,
    resetNew,
    updateForm,
    updatePolicy,
    updateCustomConfig,
    updateBlockPage,
    updateCustomRules,
    beginSave,
    finishSave,
    clearError,
  } = draftActions;

  useEffect(() => {
    if (siteId && siteQuery.data) {
      applySiteRecord(siteQuery.data);
    }
  }, [siteId, siteQuery.data, applySiteRecord]);

  useEffect(() => {
    if (isNew && listenersQuery.data && !rulePolicyQuery.loading) {
      initializeNew(rulePolicyQuery.data?.default_policy);
    }
  }, [
    isNew,
    listenersQuery.data,
    rulePolicyQuery.data,
    rulePolicyQuery.loading,
    initializeNew,
  ]);

  const customRuleDefinitions = rulePolicyQuery.data?.custom_rules ?? [];

  const save = async () => {
    if (!form || !validation) return;
    if (!validation.valid || !validation.input) {
      toast.error('配置校验未通过', new Error('请先修正标红的配置项后再保存。'));
      return;
    }
    beginSave();
    try {
      if (siteId) {
        if (!etag) {
          throw new Error('站点内容尚未同步，请重新加载后再保存。');
        }
        const saved = await client.updateSite(siteId, validation.input, etag);
        applySiteRecord(saved);
        revisionsQuery.reload();
        toast.success(
          '站点配置已保存并生效',
          `当前生效版本 ${saved.active_revision}`,
        );
      } else {
        const created = await client.createSite(validation.input);
        toast.success('防护站点已创建并生效', created.name);
        navigate(`/sites/${encodeURIComponent(created.id)}`, { replace: true });
      }
      finishSave();
    } catch (error) {
      finishSave(error);
      toast.error(
        siteId ? '保存站点配置失败' : '创建站点失败',
        new Error(friendlySiteError(error, siteId ? '保存' : '创建')),
      );
    }
  };

  const reload = () => {
    if (isNew) {
      resetNew(rulePolicyQuery.data?.default_policy);
      return;
    }
    if (dirty && !window.confirm('当前有未保存的更改，确定重新加载已保存的配置？')) {
      return;
    }
    clearError();
    listenersQuery.reload();
    certificatesQuery.reload();
    siteQuery.reload();
    revisionsQuery.reload();
  };

  const handleRestored = (record: Parameters<typeof applySiteRecord>[0]) => {
    applySiteRecord(record);
    revisionsQuery.reload();
  };

  const remove = async (): Promise<boolean> => {
    if (!siteId || deleting) return false;
    if (!etag) {
      toast.error('删除站点失败', new Error('站点内容尚未同步，请重新加载后再删除。'));
      return false;
    }
    setDeleting(true);
    try {
      await client.deleteSite(siteId, etag);
      toast.success('防护站点已删除', form?.name.trim() || siteName);
      navigate('/sites', { replace: true });
      return true;
    } catch (error) {
      toast.error('删除站点失败', new Error(friendlySiteError(error, '删除')));
      return false;
    } finally {
      setDeleting(false);
    }
  };

  return {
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
      ...draftState,
      revisions,
      listeners,
      customRuleDefinitions,
      saveProblem: saveError ? toProblem(saveError) : null,
      deleting,
    },
    validation: draftValidation,
    actions: {
      updateName: draftActions.updateName,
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
  };
}
