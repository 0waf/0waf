import type { ReactNode } from 'react';
import type { PolicyDocument, RuleCatalog } from '../../api/types';
import type { PolicyEditingValidation } from '../../lib/policy';
import type { PolicySection } from '../../lib/policySections';
import { AllowlistEditor } from './AllowlistEditor';
import { BodyEditor } from './BodyEditor';
import { CCEditor } from './CCEditor';
import { ExceptionsEditor } from './ExceptionsEditor';
import { GeoEditor } from './GeoEditor';
import { HttpEditor } from './HttpEditor';
import { PolicyBasicsEditor } from './PolicyBasicsEditor';

export function PolicySectionEditor({
  section,
  document,
  validation,
  catalog,
  catalogLoading,
  catalogError,
  onRetryCatalog,
  onUpdateDocument,
  renderCustom,
}: {
  section: PolicySection;
  document: PolicyDocument;
  validation: PolicyEditingValidation;
  catalog?: RuleCatalog;
  catalogLoading: boolean;
  catalogError: unknown;
  onRetryCatalog: () => void;
  onUpdateDocument: (mutate: (next: PolicyDocument) => void) => void;
  renderCustom?: () => ReactNode;
}) {
  const updateSection = <K extends keyof PolicyDocument>(
    key: K,
    mutate: (value: PolicyDocument[K]) => void,
  ) => {
    onUpdateDocument((next) => mutate(next[key]));
  };

  switch (section) {
    case 'basics':
      return (
        <PolicyBasicsEditor
          document={document}
          onChange={onUpdateDocument}
          catalog={catalog}
          catalogLoading={catalogLoading}
          catalogError={catalogError}
          onRetryCatalog={onRetryCatalog}
        />
      );
    case 'allowlist':
      return (
        <AllowlistEditor
          policy={document.allowlist}
          onChange={(mutate) => updateSection('allowlist', mutate)}
          validation={validation.allowlist}
        />
      );
    case 'exceptions':
      return (
        <ExceptionsEditor
          policy={document.exceptions}
          onChange={(mutate) => updateSection('exceptions', mutate)}
          validation={validation.exceptions}
          catalog={catalog}
          catalogLoading={catalogLoading}
          catalogError={catalogError}
        />
      );
    case 'geo':
      return (
        <GeoEditor
          policy={document.geo}
          onChange={(mutate) => updateSection('geo', mutate)}
        />
      );
    case 'cc':
      return (
        <CCEditor
          policy={document.cc}
          onChange={(mutate) => updateSection('cc', mutate)}
          validation={validation.cc}
        />
      );
    case 'http':
      return (
        <HttpEditor
          policy={document.http}
          onChange={(mutate) => updateSection('http', mutate)}
          validation={validation.http}
        />
      );
    case 'body':
      return (
        <BodyEditor
          policy={document.waf.body}
          onChange={(mutate) => updateSection('waf', (next) => mutate(next.body))}
          validation={validation.body}
        />
      );
    case 'custom':
      return renderCustom ? renderCustom() : null;
  }
}
