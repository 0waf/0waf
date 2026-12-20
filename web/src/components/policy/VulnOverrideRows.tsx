import { InlineSwitch } from './primitives';

function OverrideRow({
  id,
  enabled,
  mono = false,
  onReset,
  onToggle,
}: {
  id: string;
  enabled: boolean;
  mono?: boolean;
  onReset: () => void;
  onToggle: (enabled: boolean) => void;
}) {
  return (
    <div className="form-switch-cell" style={{ justifyContent: 'space-between', gap: 10 }}>
      <div>
        <strong className={mono ? 'mono' : undefined}>{id}</strong>
        <div className="micro muted">当前状态：{enabled ? '已启用' : '已停用'}</div>
      </div>
      <div className="actions">
        <button
          type="button"
          className="button small"
          onClick={onReset}
          aria-label={`恢复默认：${id}`}
        >
          恢复默认
        </button>
        <InlineSwitch
          ariaLabel={`${id} 启用`}
          checked={enabled}
          onChange={onToggle}
        />
      </div>
    </div>
  );
}

export function OverrideRows({
  familyEntries,
  ruleEntries,
  onResetFamily,
  onToggleFamily,
  onResetRule,
  onToggleRule,
}: {
  familyEntries: Array<[string, boolean]>;
  ruleEntries: Array<[string, boolean]>;
  onResetFamily: (familyID: string) => void;
  onToggleFamily: (familyID: string, enabled: boolean) => void;
  onResetRule: (ruleID: string) => void;
  onToggleRule: (ruleID: string, enabled: boolean) => void;
}) {
  return (
    <div className="stack gap-8">
      {familyEntries.map(([familyID, enabled]) => (
        <OverrideRow
          key={`family-${familyID}`}
          id={`子类 ${familyID}`}
          enabled={enabled}
          onReset={() => onResetFamily(familyID)}
          onToggle={(checked) => onToggleFamily(familyID, checked)}
        />
      ))}
      {ruleEntries.map(([ruleID, enabled]) => (
        <OverrideRow
          key={`rule-${ruleID}`}
          id={ruleID}
          mono
          enabled={enabled}
          onReset={() => onResetRule(ruleID)}
          onToggle={(checked) => onToggleRule(ruleID, checked)}
        />
      ))}
    </div>
  );
}
