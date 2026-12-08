import React from 'react';
import { Lock, Building2, Key, Sun, Moon, ShieldCheck, Menu, Globe } from 'lucide-react';
import { BrandLogo } from '../common/BrandLogo';
import { NAV_META, NavView } from './navMeta';
import { useAuth } from '../../context/AuthContext';
import { usePermissions } from '../../hooks/usePermissions';
import { useTheme } from '../../context/ThemeContext';
import { useQuery } from '@tanstack/react-query';
import { adminApi } from '../../api/admin';
import { queryKeys } from '../../api/queryKeys';

interface HeaderProps {
  currentView: NavView;
  isCLIRoute?: boolean;
  mobileNavOpen?: boolean;
  onToggleMobileNav?: () => void;
  navToggleRef?: React.RefObject<HTMLButtonElement>;
}

export const Header: React.FC<HeaderProps> = ({
  currentView,
  isCLIRoute = false,
  mobileNavOpen = false,
  onToggleMobileNav,
  navToggleRef,
}) => {
  const {
    adminKey,
    authMode,
    operator,
    currentUser,
    isUnlocked,
    sessionVersion,
    logout,
    activeOrgId,
    setActiveOrgId,
  } = useAuth();
  const { canListOrgs } = usePermissions();
  const { theme, toggleTheme } = useTheme();

  const { data: orgsData } = useQuery({
    queryKey: queryKeys.orgs(sessionVersion),
    queryFn: () => adminApi.listOrgs(adminKey),
    enabled: isUnlocked && canListOrgs,
    staleTime: 60000,
  });

  const identityLabel = currentUser?.email || operator?.actor_id || 'operator';
  const viewMeta = NAV_META[currentView];
  const breadcrumbLabel = isCLIRoute ? 'CLI Login' : viewMeta.label;
  const isClusterScoped = !isCLIRoute && viewMeta.scope === 'cluster';

  return (
    <header className="h-16 border-b border-border bg-canvas px-3 sm:px-6 flex items-center justify-between gap-2 sticky top-0 z-30">
      <div className="flex items-center gap-2.5 sm:gap-4 min-w-0">
        {isUnlocked && onToggleMobileNav && (
          <button
            ref={navToggleRef}
            type="button"
            onClick={onToggleMobileNav}
            aria-label={mobileNavOpen ? 'Close navigation' : 'Open navigation'}
            aria-expanded={mobileNavOpen}
            aria-controls="primary-nav-sidebar"
            className="lg:hidden w-8 h-8 rounded-lg border border-border bg-surface-base text-brand-body hover:text-brand-title hover:border-border-strong flex items-center justify-center shrink-0 transition-colors"
          >
            <Menu className="w-4 h-4" aria-hidden="true" />
          </button>
        )}

        <div className="flex items-center gap-2.5 shrink-0">
          <BrandLogo className="w-7 h-7 shrink-0" decorative />
          <div className="flex flex-col">
            <span className="font-bold text-sm tracking-tight text-brand-title leading-none">
              GoRoute
            </span>
            <span className="text-xs text-brand-muted mt-0.5 hidden sm:inline">Control Plane</span>
          </div>
        </div>

        {isUnlocked && (
          <>
            <div className="h-5 w-px bg-border hidden sm:block shrink-0" />
            <div className="hidden sm:flex items-center gap-2 text-xs text-brand-muted min-w-0">
              <span className="text-brand-title font-medium truncate">{breadcrumbLabel}</span>
              {isClusterScoped && (
                <span
                  className="hidden md:inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-surface-elevated border border-border text-xs text-brand-muted whitespace-nowrap shrink-0"
                  title="This view displays cluster-wide gateway state independent of the selected organization."
                >
                  <Globe className="w-3 h-3" aria-hidden="true" />
                  Cluster-wide
                </span>
              )}
            </div>
          </>
        )}
      </div>

      <div className="flex items-center gap-2 shrink-0">
        {isUnlocked && (
          <div
            className={`flex items-center gap-1.5 bg-surface-elevated border border-border rounded-md px-2 py-1 text-xs max-w-[140px] sm:max-w-[220px] ${
              isClusterScoped ? 'opacity-80' : ''
            }`}
          >
            <Building2 className="w-3.5 h-3.5 text-brand-muted shrink-0" aria-hidden="true" />
            {canListOrgs ? (
              <select
                id="active-organization-select"
                name="activeOrgId"
                aria-label="Active organization"
                value={activeOrgId}
                onChange={(e) => setActiveOrgId(e.target.value)}
                className="bg-transparent text-brand-title cursor-pointer text-xs font-medium rounded min-w-0 truncate"
              >
                {orgsData?.data && orgsData.data.length > 0 ? (
                  orgsData.data.map((org) => (
                    <option key={org.id} value={org.id} className="bg-surface-elevated text-brand-title">
                      {org.name} ({org.id})
                    </option>
                  ))
                ) : (
                  <option value={activeOrgId} className="bg-surface-elevated text-brand-title">
                    {activeOrgId}
                  </option>
                )}
              </select>
            ) : (
              <span className="text-brand-title text-xs font-medium font-mono truncate" title="Scoped organization">
                {activeOrgId}
              </span>
            )}
          </div>
        )}

        <button
          type="button"
          onClick={toggleTheme}
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          title={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
          className="w-8 h-8 rounded-lg border border-border bg-surface-base text-brand-muted hover:border-accent-primary hover:bg-accent-soft hover:text-accent-primary flex items-center justify-center shrink-0 transition-colors"
        >
          {theme === 'dark' ? <Sun className="w-4 h-4" aria-hidden="true" /> : <Moon className="w-4 h-4" aria-hidden="true" />}
        </button>

        {isUnlocked ? (
          <button
            type="button"
            onClick={() => void logout()}
            aria-label={authMode === 'session' ? `${identityLabel} · Sign Out` : 'Break-Glass · Lock'}
            className="flex items-center gap-1.5 text-xs text-accent-primary hover:text-status-danger bg-accent-soft hover:bg-status-danger/10 border border-accent-primary/30 hover:border-status-danger/40 px-2.5 py-1 rounded-md transition-colors font-mono whitespace-nowrap shrink-0"
            title={`Signed in as ${identityLabel} (${operator?.role || 'admin'}). Click to sign out.`}
          >
            {authMode === 'session' ? <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" /> : <Key className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />}
            <span className="hidden md:inline font-mono text-xs">
              {authMode === 'session' ? `${identityLabel} · Sign Out` : 'Break-Glass · Lock'}
            </span>
          </button>
        ) : (
          <span className="flex items-center gap-1.5 text-xs status-warning border px-2.5 py-1 rounded-md font-mono whitespace-nowrap shrink-0">
            <Lock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>Locked</span>
          </span>
        )}
      </div>
    </header>
  );
};
