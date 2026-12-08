import React, { useId } from 'react';
import { INPUT_CLS, MONO_INPUT_CLS } from './Modal';

export type AllowMode = 'inherit' | 'deny' | 'allowlist';
export type AllowState = { mode: AllowMode; text: string };

export const INHERIT_ALLOW: AllowState = { mode: 'inherit', text: '' };

export const parseCSVList = (s?: string): string[] =>
  (s || '').split(',').map((x) => x.trim()).filter(Boolean);

export const initAllowState = (v?: string[] | null): AllowState =>
  v == null
    ? INHERIT_ALLOW
    : v.length === 0
      ? { mode: 'deny', text: '' }
      : { mode: 'allowlist', text: v.join(', ') };

export const encodeAllowState = (s: AllowState, _isEdit?: boolean): string[] | null =>
  s.mode === 'inherit' ? null : s.mode === 'deny' ? [] : parseCSVList(s.text);

export const Allowlist3StateField: React.FC<{
  label: string;
  state: AllowState;
  onChange: (next: AllowState) => void;
  placeholder: string;
}> = ({ label, state, onChange, placeholder }) => {
  const modeId = useId();
  const textId = useId();

  return (
    <fieldset className="space-y-1">
      <legend className="text-xs font-medium text-brand-body">{label}</legend>
      <p className="text-[10px] text-brand-muted">
        Inherit the parent scope, deny every entry, or allow only the listed entries.
      </p>
      <div className="flex gap-2">
        <label htmlFor={modeId} className="sr-only">
          {label} mode
        </label>
        <select
          id={modeId}
          name={modeId}
          aria-label={`${label} mode`}
          value={state.mode}
          onChange={(e) => onChange({ ...state, mode: e.target.value as AllowMode })}
          className={`${INPUT_CLS} w-36 shrink-0`}
        >
          <option value="inherit">Inherit</option>
          <option value="deny">Deny All</option>
          <option value="allowlist">Allow Selected</option>
        </select>
        {state.mode === 'allowlist' && (
          <>
            <label htmlFor={textId} className="sr-only">
              {label} allowlist entries
            </label>
            <input
              id={textId}
              name={textId}
              type="text"
              aria-label={`${label} allowlist entries`}
              value={state.text}
              onChange={(e) => onChange({ ...state, text: e.target.value })}
              placeholder={placeholder}
              className={MONO_INPUT_CLS}
            />
          </>
        )}
      </div>
    </fieldset>
  );
};
