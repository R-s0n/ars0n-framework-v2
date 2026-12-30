import React from 'react';
import Button from './Button';
import Callout from './Callout';

// An update replaces the page's files. A page that was open before it still asks for the old ones.
const FILE_IS_GONE = /dynamically imported module|importing a module script failed|unable to preload css/i;
const RELOADED_AT = 'ars0n:reloaded-after-update';

// Once a minute at most: when the server is down, a reload does not help and must not repeat itself.
function mayReload() {
  try {
    if (Date.now() - Number(sessionStorage.getItem(RELOADED_AT) || 0) < 60000) return false;
    sessionStorage.setItem(RELOADED_AT, String(Date.now()));
    return true;
  } catch {
    return false;
  }
}

const reloadPage = () => window.location.reload();

class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }

  componentDidCatch(error, errorInfo) {
    if (typeof console !== 'undefined' && console.error) {
      console.error('[ErrorBoundary] Uncaught UI error:', error, errorInfo);
    }
    if (FILE_IS_GONE.test(error?.message || '') && mayReload()) (this.props.onReload || reloadPage)();
  }

  handleReset = () => {
    this.setState({ hasError: false, error: null });
  };

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }
    const message = this.state.error?.message || 'An unexpected interface error occurred.';
    const reload = this.props.onReload || reloadPage;
    if (FILE_IS_GONE.test(message)) {
      return (
        <div className="af-auth-page">
          <div className="af-auth-wrap" style={{ maxWidth: '40rem' }}>
            <div className="af-auth-card">
              <h1 className="af-auth-heading">Reload this page</h1>
              <p className="mb-0" style={{ color: 'var(--text-secondary)', fontSize: 'var(--font-size-14)' }}>
                The framework was updated while this page was open, or it is not running right now. Your scans and results are safe.
              </p>
              <div className="d-flex gap-2">
                <Button tier="primary" size="md" onClick={reload}>
                  Reload page
                </Button>
              </div>
            </div>
          </div>
        </div>
      );
    }
    return (
      <div className="af-auth-page">
        <div className="af-auth-wrap" style={{ maxWidth: '40rem' }}>
          <div className="af-auth-card">
            <h1 className="af-auth-heading">Interface error recovered</h1>
            <p className="mb-0" style={{ color: 'var(--text-secondary)', fontSize: 'var(--font-size-14)' }}>
              The interface hit an unexpected error. Your scans and database state are unaffected.
            </p>
            <Callout tone="danger" compact>
              <span className="af-mono">{message}</span>
            </Callout>
            <div className="d-flex gap-2">
              <Button tier="primary" size="md" onClick={reload}>
                Reload page
              </Button>
              <Button tier="secondary" size="md" onClick={this.handleReset}>
                Try to continue
              </Button>
            </div>
          </div>
        </div>
      </div>
    );
  }
}

export default ErrorBoundary;
