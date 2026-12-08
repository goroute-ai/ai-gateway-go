import React, { useState, useEffect, useRef, useCallback, Suspense, lazy } from 'react';
import { Header } from './components/layout/Header';
import { Sidebar, NavView } from './components/layout/Sidebar';
import { NAV_META, VALID_VIEWS } from './components/layout/navMeta';
import { ErrorBoundary } from './components/common/ErrorBoundary';
import { notifyUrlParamChange } from './hooks/useUrlState';
import { useAuth } from './context/AuthContext';
import { AlertTriangle, RefreshCw } from 'lucide-react';

const LoginView = lazy(() => import('./views/LoginView').then((m) => ({ default: m.LoginView })));
const CLILoginView = lazy(() => import('./views/CLILoginView').then((m) => ({ default: m.CLILoginView })));
const OverviewView = lazy(() => import('./views/OverviewView').then((m) => ({ default: m.OverviewView })));
const PlaygroundView = lazy(() => import('./views/PlaygroundView').then((m) => ({ default: m.PlaygroundView })));
const OrganizationsView = lazy(() => import('./views/OrganizationsView').then((m) => ({ default: m.OrganizationsView })));
const KeysView = lazy(() => import('./views/KeysView').then((m) => ({ default: m.KeysView })));
const CredentialsView = lazy(() => import('./views/CredentialsView').then((m) => ({ default: m.CredentialsView })));
const ModelsView = lazy(() => import('./views/ModelsView').then((m) => ({ default: m.ModelsView })));
const FinOpsView = lazy(() => import('./views/FinOpsView').then((m) => ({ default: m.FinOpsView })));
const GuardrailsView = lazy(() => import('./views/GuardrailsView').then((m) => ({ default: m.GuardrailsView })));
const AgenticView = lazy(() => import('./views/AgenticView').then((m) => ({ default: m.AgenticView })));
const ConfigView = lazy(() => import('./views/ConfigView').then((m) => ({ default: m.ConfigView })));

function parseViewFromPath(pathname: string): NavView {
  const stripped = pathname.replace(/^\/ui\/?/, '').split('/')[0] as NavView;
  return VALID_VIEWS.has(stripped) ? stripped : 'overview';
}

function isCLILoginPath(pathname: string): boolean {
  const stripped = pathname.replace(/^\/ui\/?/, '').split('/')[0];
  return stripped === 'cli';
}

const ViewLoadingFallback = () => (
  <div className="flex items-center justify-center h-64 text-brand-muted font-mono text-xs gap-2">
    <RefreshCw className="w-4 h-4 animate-spin text-accent-primary" aria-hidden="true" />
    <span>Loading view components...</span>
  </div>
);

export const App: React.FC = () => {
  const [activeView, setActiveView] = useState<NavView>(() => parseViewFromPath(window.location.pathname));
  const [isCLIRoute, setIsCLIRoute] = useState<boolean>(() => isCLILoginPath(window.location.pathname));
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const navToggleRef = useRef<HTMLButtonElement>(null);
  const { isUnlocked, isBootstrapping, deprecatedKeyRevokeAt } = useAuth();

  const closeMobileNav = useCallback(() => setMobileNavOpen(false), []);

  const navigateTo = (view: NavView, search = '') => {
    setIsCLIRoute(false);
    setActiveView(view);
    setMobileNavOpen(false);
    const normalizedSearch = search && !search.startsWith('?') ? `?${search}` : search;
    const basePath = view === 'overview' ? '/ui/' : `/ui/${view}`;
    const targetUrl = `${basePath}${normalizedSearch}`;
    if (window.location.pathname !== basePath || window.location.search !== normalizedSearch) {
      window.history.pushState({ view }, '', targetUrl);
      notifyUrlParamChange();
    }
    window.scrollTo(0, 0);
  };

  useEffect(() => {
    const onPopState = () => {
      setIsCLIRoute(isCLILoginPath(window.location.pathname));
      setActiveView(parseViewFromPath(window.location.pathname));
      setMobileNavOpen(false);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    if (!isUnlocked) {
      setMobileNavOpen(false);
      document.title = 'Sign In · GoRoute Control Plane';
      return;
    }
    const label = isCLIRoute ? 'Approve CLI Login' : NAV_META[activeView].label;
    document.title = `${label} · GoRoute Control Plane`;
  }, [activeView, isCLIRoute, isUnlocked]);

  const renderActiveView = () => {
    if (isCLIRoute) {
      return <CLILoginView onDone={() => navigateTo('overview')} />;
    }
    switch (activeView) {
      case 'overview':
        return (
          <OverviewView
            onNavigateToPlayground={() => navigateTo('playground')}
            onNavigateToConfig={() => navigateTo('config')}
            onNavigate={navigateTo}
          />
        );
      case 'playground':
        return (
          <PlaygroundView
            onInspectInFinOps={(id) => navigateTo('finops', `tab=spend&q=${encodeURIComponent(id)}`)}
          />
        );
      case 'organizations':
        return <OrganizationsView />;
      case 'keys':
        return <KeysView onNavigateToPlayground={() => navigateTo('playground')} />;
      case 'credentials':
        return <CredentialsView />;
      case 'models':
        return <ModelsView />;
      case 'finops':
        return <FinOpsView />;
      case 'guardrails':
        return <GuardrailsView />;
      case 'agentic':
        return <AgenticView />;
      case 'config':
        return <ConfigView />;
      default:
        return (
          <OverviewView
            onNavigateToPlayground={() => navigateTo('playground')}
            onNavigateToConfig={() => navigateTo('config')}
            onNavigate={navigateTo}
          />
        );
    }
  };

  return (
    <div className="min-h-screen bg-canvas text-brand-body flex flex-col font-sans selection:bg-accent-primary/20 selection:text-accent-glow">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:px-3 focus:py-1.5 focus:rounded-md focus:bg-accent-primary focus:text-accent-contrast focus:text-xs focus:font-semibold"
      >
        Skip to main content
      </a>
      <Header
        currentView={activeView}
        isCLIRoute={isCLIRoute}
        mobileNavOpen={mobileNavOpen}
        onToggleMobileNav={() => setMobileNavOpen((open) => !open)}
        navToggleRef={navToggleRef}
      />

      <div className="flex flex-1 min-w-0">
        {isUnlocked && (
          <Sidebar
            activeView={activeView}
            onSelectView={navigateTo}
            mobileOpen={mobileNavOpen}
            onCloseMobile={closeMobileNav}
            triggerRef={navToggleRef}
          />
        )}

        <main id="main" tabIndex={-1} className="flex-1 min-w-0 p-4 sm:p-6 overflow-x-clip">
          {isBootstrapping ? (
            <ViewLoadingFallback />
          ) : !isUnlocked ? (
            <ErrorBoundary>
              <Suspense fallback={<ViewLoadingFallback />}>
                <LoginView />
              </Suspense>
            </ErrorBoundary>
          ) : (
            <>
              {deprecatedKeyRevokeAt && (
                <div className="mb-4 p-3 rounded-lg border status-warning flex items-center gap-2 text-xs font-mono">
                  <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>
                    Authenticated with a deprecated virtual key in grace period.
                    {deprecatedKeyRevokeAt !== 'scheduled'
                      ? ` Revokes at ${new Date(deprecatedKeyRevokeAt).toLocaleString()}.`
                      : ''}
                  </span>
                </div>
              )}
              <ErrorBoundary
                key={`${activeView}:${isCLIRoute ? 'cli' : 'app'}`}
                onReturnHome={() => navigateTo('overview')}
              >
                <Suspense fallback={<ViewLoadingFallback />}>
                  {renderActiveView()}
                </Suspense>
              </ErrorBoundary>
            </>
          )}
        </main>
      </div>
    </div>
  );
};
