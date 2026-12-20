import { useRef, useState, type ChangeEvent } from 'react';
import { Upload } from 'lucide-react';
import { formatBytes } from '../../lib/format';
import {
  MAX_RULE_PACKAGE_BYTES,
  readRulePackageFile,
  validateRulePackageFile,
  validateRulePackageText,
} from '../../lib/ruleFeed';
import {
  Field,
  InlineNote,
  Panel,
  Tag,
} from '../ui';

export function RuleFeedImportPanel({
  busy,
  disabled,
  error,
  success,
  onImport,
  onClearFeedback,
}: {
  busy: boolean;
  disabled: boolean;
  error: string | null;
  success: string | null;
  onImport: (packageJson: string) => Promise<boolean>;
  onClearFeedback: () => void;
}) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);

  const handleFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const selected = event.target.files?.[0] ?? null;
    onClearFeedback();
    setFile(selected);
    setFileError(selected ? validateRulePackageFile(selected) : null);
  };

  const handleImport = async () => {
    if (!file || busy || disabled) return;
    const invalidFile = validateRulePackageFile(file);
    if (invalidFile) {
      setFileError(invalidFile);
      return;
    }
    let packageJson: string;
    try {
      packageJson = await readRulePackageFile(file);
    } catch {
      setFileError('无法读取所选文件，请重新选择后重试。');
      return;
    }
    const invalidText = validateRulePackageText(packageJson);
    if (invalidText) {
      setFileError(invalidText);
      return;
    }
    setFileError(null);
    const imported = await onImport(packageJson);
    if (imported) {
      setFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  return (
    <Panel
      title="离线导入"
      subtitle="上传 JSON 规则包，由服务端校验后原子应用"
      action={<Upload size={16} aria-hidden="true" />}
    >
      <div className="panel-body stack gap-14">
        <Field
          label="规则包文件"
          htmlFor="rule-feed-file"
          hint={`支持 .json 格式的最小规则包或签名 feed 规则包（签名包需已配置验签公钥），大小不超过 ${formatBytes(MAX_RULE_PACKAGE_BYTES)}；文件内容不会显示在提示或日志中。`}
          error={fileError ?? undefined}
        >
          <input
            ref={fileInputRef}
            id="rule-feed-file"
            name="rule_feed_file"
            type="file"
            accept=".json,application/json"
            className="rule-file-input"
            disabled={busy || disabled}
            onChange={handleFileChange}
          />
        </Field>

        {file && (
          <div className="rule-file-meta">
            <span>
              已选择：<strong>{file.name}</strong>
            </span>
            <Tag tone={fileError ? 'danger' : 'info'}>
              {formatBytes(file.size)}
            </Tag>
          </div>
        )}

        <InlineNote tone="info">
          签名 feed 规则包会校验 Ed25519 签名与防回滚 sequence；导入成功后将替换当前规则目录并立即应用，失败会保留原有规则和配置。
        </InlineNote>

        {error && (
          <InlineNote tone="danger">
            <span role="alert"><strong>导入失败：</strong>{error}</span>
          </InlineNote>
        )}
        {success && (
          <InlineNote tone="ok">
            <span role="status"><strong>导入成功：</strong>{success}</span>
          </InlineNote>
        )}

        <div className="form-actions">
          <button
            type="button"
            className="button primary"
            disabled={!file || Boolean(fileError) || busy || disabled}
            onClick={() => { void handleImport(); }}
          >
            {busy ? (
              <span className="spinner" aria-hidden="true" />
            ) : (
              <Upload size={14} aria-hidden="true" />
            )}
            {busy ? '导入中…' : '导入规则包'}
          </button>
        </div>
      </div>
    </Panel>
  );
}
