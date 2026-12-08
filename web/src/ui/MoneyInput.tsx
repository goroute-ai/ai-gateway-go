import React, { useId } from 'react';
import { MONO_INPUT_CLS } from './styles';

export interface MoneyInputProps {
  id?: string;
  name?: string;
  label: string;
  unit?: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  required?: boolean;
  disabled?: boolean;
  error?: string | null;
  helpText?: string;
}

export const MoneyInput: React.FC<MoneyInputProps> = ({
  id,
  name,
  label,
  unit,
  value,
  onChange,
  placeholder = '0.00',
  required = false,
  disabled = false,
  error,
  helpText,
}) => {
  const autoId = useId();
  const inputId = id || autoId;
  const errId = error ? `${inputId}-error` : undefined;

  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between gap-2">
        <label htmlFor={inputId} className="block text-xs font-medium text-brand-body">
          {label}
          {required && <span className="text-status-danger ml-0.5">*</span>}
        </label>
        {unit && <span className="text-xs text-brand-muted font-mono">{unit}</span>}
      </div>
      <div className="relative">
        <span
          aria-hidden="true"
          className="absolute left-2.5 top-1/2 -translate-y-1/2 text-xs font-mono text-brand-muted select-none"
        >
          $
        </span>
        <input
          id={inputId}
          name={name || inputId}
          type="text"
          inputMode="decimal"
          required={required}
          disabled={disabled}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder={placeholder}
          aria-invalid={error ? 'true' : undefined}
          aria-describedby={errId}
          className={`${MONO_INPUT_CLS} pl-6 tabular-nums ${error ? 'border-status-danger' : ''}`}
        />
      </div>
      {error ? (
        <p id={errId} role="alert" className="text-xs text-status-danger">
          {error}
        </p>
      ) : helpText ? (
        <p className="text-xs text-brand-muted">{helpText}</p>
      ) : null}
    </div>
  );
};
