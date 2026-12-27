import React from 'react';
import { Form } from 'react-bootstrap';
import { AppModal, Button, Callout } from '../components/ui';
import { usePastedDomains } from '../utils/addCompanyDomains';

export default function ReverseWhoisModal({
  show,
  handleClose,
  onHide,
  companyName,
  onDomainAdd,
  error,
  onClearError,
}) {
  const closeFn = onHide || handleClose;
  const pasted = usePastedDomains(onDomainAdd);

  const openViewDNS = () => {
    const url = `https://viewdns.info/reversewhois/?q=${encodeURIComponent(companyName || '')}`;
    window.open(url, '_blank', 'noopener,noreferrer');
  };

  const openWhoxy = () => {
    window.open('https://www.whoxy.com/reverse-whois/', '_blank', 'noopener,noreferrer');
  };

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="md"
      title="Reverse whois lookup"
      dirty={pasted.text.trim() !== ''}
      onDiscardFromGuard={() => pasted.setText('')}
      lead={companyName ? `${companyName} \u00b7 open an external lookup and add discovered domains` : 'Open an external lookup and add discovered domains'}
      closeInFooter
    >
      <div className="af-form-stack">
        <div className="af-a5-form-grid">
          <div className="af-a5-card">
            <strong className="af-a5-card-title">ViewDNS</strong>
            <div className="af-a5-muted">
              Free reverse WHOIS lookup searching for domains registered to the same organization or contact.
            </div>
            <div className="mt-auto">
              <Button tier="secondary" size="sm" icon="bi-box-arrow-up-right" onClick={openViewDNS}>
                Open ViewDNS (viewdns.info)
              </Button>
            </div>
          </div>

          <div className="af-a5-card">
            <strong className="af-a5-card-title">Whoxy</strong>
            <div className="af-a5-muted">
              Reverse WHOIS lookup. Choose &quot;Company Name&quot; and search for <strong>{companyName}</strong>.
            </div>
            <div className="mt-auto">
              <Button tier="secondary" size="sm" icon="bi-box-arrow-up-right" onClick={openWhoxy}>
                Open Whoxy (whoxy.com)
              </Button>
            </div>
          </div>
        </div>

        <Form className="af-a5-stack" onSubmit={pasted.submit}>
          <Form.Label htmlFor="af-rw-domain" className="af-a5-muted mb-0">
            Add discovered domains
          </Form.Label>
          <div className="af-a5-inline">
            <Form.Control
              id="af-rw-domain"
              type="text"
              style={{ flex: '1 1 14rem' }}
              placeholder="example.com, example.net"
              value={pasted.text}
              onChange={(e) => {
                pasted.setText(e.target.value);
                if (error && onClearError) onClearError();
              }}
            />
            <Button type="submit" tier="primary" size="md" busy={pasted.adding} busyLabel="Adding…" disabled={!pasted.text.trim()}>
              Add domains
            </Button>
          </div>
          <div className="af-a5-hint">
            Paste one or more domains or web addresses. Domains added here belong to {companyName || 'this company'} and appear in consolidation.
          </div>
          {error && <Callout tone="danger" compact>{error}</Callout>}
        </Form>
      </div>
    </AppModal>
  );
}
