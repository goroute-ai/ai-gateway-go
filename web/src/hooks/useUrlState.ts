import { useState, useEffect, useCallback } from 'react';

const URL_PARAM_EVENT = 'goroute:url-param-change';

export function notifyUrlParamChange(): void {
  window.dispatchEvent(new Event(URL_PARAM_EVENT));
}

function readParam<T extends string>(key: string, defaultValue: T, allowed?: readonly T[]): T {
  const raw = new URLSearchParams(window.location.search).get(key);
  if (raw === null) return defaultValue;
  if (allowed && !allowed.includes(raw as T)) return defaultValue;
  return raw as T;
}

/**
 * Syncs a string state value (e.g., active sub-tab or search filter) with a
 * URLSearchParams query parameter without adding a runtime router dependency.
 */
export function useUrlParam<T extends string>(
  key: string,
  defaultValue: T,
  allowed: readonly T[],
  options?: { historyMode?: 'replace' | 'push' }
): [T, (next: T) => void];
export function useUrlParam(
  key: string,
  defaultValue: string,
  allowed?: undefined,
  options?: { historyMode?: 'replace' | 'push' }
): [string, (next: string) => void];
export function useUrlParam<T extends string>(
  key: string,
  defaultValue: T,
  allowed?: readonly T[],
  options?: { historyMode?: 'replace' | 'push' }
): [T, (next: T) => void] {
  const historyMode = options?.historyMode ?? 'replace';
  const [value, setValueState] = useState<T>(() => readParam(key, defaultValue, allowed));

  useEffect(() => {
    const sync = () => {
      setValueState(readParam(key, defaultValue, allowed));
    };
    window.addEventListener('popstate', sync);
    window.addEventListener(URL_PARAM_EVENT, sync);
    return () => {
      window.removeEventListener('popstate', sync);
      window.removeEventListener(URL_PARAM_EVENT, sync);
    };
  }, [key, defaultValue, allowed]);

  const setValue = useCallback(
    (next: T) => {
      const resolved = allowed && !allowed.includes(next) ? defaultValue : next;
      setValueState(resolved);
      const params = new URLSearchParams(window.location.search);
      if (resolved === defaultValue || resolved === '') {
        params.delete(key);
      } else {
        params.set(key, resolved);
      }
      const search = params.toString();
      const nextUrl = `${window.location.pathname}${search ? `?${search}` : ''}${window.location.hash}`;
      const currentUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`;
      if (nextUrl !== currentUrl) {
        if (historyMode === 'push') {
          window.history.pushState(window.history.state, '', nextUrl);
        } else {
          window.history.replaceState(window.history.state, '', nextUrl);
        }
        notifyUrlParamChange();
      }
    },
    [key, defaultValue, allowed, historyMode]
  );

  return [value, setValue];
}
