import React from 'react';
import { AlertTriangle, RefreshCw, Home } from 'lucide-react';

interface ErrorBoundaryProps {
  children: React.ReactNode;
  onReturnHome?: () => void;
}

interface ErrorBoundaryState {
  error: Error | null;
}

function isChunkLoadError(err: Error | null): boolean {
  if (!err) return false;
  const msg = `${err.name} ${err.message}`;
  return /ChunkLoadError|Loading chunk|Failed to fetch dynamically imported module|Importing a module script failed/i.test(
    msg
  );
}

export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error): void {
    // Keep error surfaced to browser console without leaking credentials.
    console.error('[GoRoute UI] Uncaught view error:', error.name, error.message);
  }

  private handleRetry = () => {
    if (isChunkLoadError(this.state.error)) {
      window.location.reload();
      return;
    }
    this.setState({ error: null });
  };

  private handleHome = () => {
    this.setState({ error: null });
    this.props.onReturnHome?.();
  };

  render(): React.ReactNode {
    if (!this.state.error) return this.props.children;
    const chunkErr = isChunkLoadError(this.state.error);
    return (
      <div
        role="alert"
        className="max-w-lg mx-auto my-12 p-6 rounded-xl border border-status-danger/30 bg-surface-base space-y-4"
      >
        <div className="flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-status-danger shrink-0 mt-0.5" aria-hidden="true" />
          <div className="space-y-1">
            <h1 className="text-base font-semibold text-brand-title">
              {chunkErr ? 'A newer version of the UI is available' : 'This view encountered an unexpected error'}
            </h1>
            <p className="text-xs text-brand-muted">
              {chunkErr
                ? 'Reload the page to fetch the latest control plane assets.'
                : this.state.error.message || 'An unexpected rendering failure occurred.'}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2 pt-1">
          <button
            type="button"
            onClick={this.handleRetry}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-accent-primary hover:bg-accent-dark text-accent-contrast text-xs font-semibold transition-colors whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            {chunkErr ? 'Reload Page' : 'Retry View'}
          </button>
          {this.props.onReturnHome && (
            <button
              type="button"
              onClick={this.handleHome}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-surface-elevated hover:bg-surface-hover border border-border text-brand-title text-xs font-medium transition-colors whitespace-nowrap shrink-0"
            >
              <Home className="w-3.5 h-3.5" aria-hidden="true" />
              Return to Overview
            </button>
          )}
        </div>
      </div>
    );
  }
}
