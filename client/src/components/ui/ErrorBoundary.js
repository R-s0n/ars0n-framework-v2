import React from 'react';
import Button from './Button';
import Callout from './Callout';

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
  }

  handleReset = () => {
    this.setState({ hasError: false, error: null });
  };

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }
    const message = this.state.error?.message || 'An unexpected interface error occurred.';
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
              <Button tier="primary" size="md" onClick={() => window.location.reload()}>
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
