import React from 'react';
import { Container, Card, Button, Alert } from 'react-bootstrap';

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
      <Container className="py-5" style={{ maxWidth: '640px' }}>
        <Card className="bg-dark text-white border-danger shadow">
          <Card.Body className="p-4">
            <h1 className="h4 text-danger mb-3">
              <i className="bi bi-exclamation-octagon me-2" aria-hidden="true" />
              Interface Error Recovered
            </h1>
            <p className="text-white-50 mb-3">
              The UI hit an unexpected error. Your scans and database state are unaffected.
            </p>
            <Alert variant="danger" className="py-2 small font-monospace mb-4">
              {message}
            </Alert>
            <div className="d-flex gap-2">
              <Button variant="danger" onClick={() => window.location.reload()}>
                Reload Page
              </Button>
              <Button variant="outline-light" onClick={this.handleReset}>
                Try to Continue
              </Button>
            </div>
          </Card.Body>
        </Card>
      </Container>
    );
  }
}

export default ErrorBoundary;
