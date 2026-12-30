import React, { useCallback, useEffect, useState } from 'react';
import { AppModal, Button, Callout, showToast } from '../components/ui';
import { copyToClipboard } from '../utils/miscUtils';

function formatCountdown(ms) {
  if (!Number.isFinite(ms) || ms <= 0) return '0:00';
  const totalSec = Math.ceil(ms / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return `${mins}:${String(secs).padStart(2, '0')}`;
}

export default function ExtensionInstallModal({ show, onHide, handleClose }) {
  const closeFn = onHide || handleClose;
  const [pairCodeData, setPairCodeData] = useState(null);
  const [generating, setGenerating] = useState(false);
  const [pairError, setPairError] = useState('');
  const [nowMs, setNowMs] = useState(() => Date.now());

  const serverUrl = typeof window !== 'undefined' && window.location?.origin
    ? window.location.origin
    : 'http://localhost';

  const generatePairCode = useCallback(async () => {
    setGenerating(true);
    setPairError('');
    try {
      const res = await fetch('/api/auth/extension/pair-code', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'Chrome Extension' }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.message || 'Could not generate pairing code.');
      }
      const fallbackExpiry = Date.now() + 5 * 60 * 1000;
      const parsedExpiry = data.expires_at ? Date.parse(data.expires_at) : fallbackExpiry;
      setPairCodeData({
        code: data.pair_code || '',
        expiresAtMs: Number.isFinite(parsedExpiry) ? parsedExpiry : fallbackExpiry,
      });
      setNowMs(Date.now());
    } catch (err) {
      setPairError(err.message || 'Could not generate pairing code.');
    } finally {
      setGenerating(false);
    }
  }, []);

  useEffect(() => {
    if (show) {
      generatePairCode();
    } else {
      setPairCodeData(null);
      setPairError('');
    }
  }, [show, generatePairCode]);

  useEffect(() => {
    if (!show || !pairCodeData?.expiresAtMs) return undefined;
    const timer = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [show, pairCodeData]);

  const remainingMs = pairCodeData?.expiresAtMs ? Math.max(0, pairCodeData.expiresAtMs - nowMs) : 0;
  const isExpired = Boolean(pairCodeData && remainingMs <= 0);

  const handleCopy = async (text, label) => {
    const ok = await copyToClipboard(text);
    if (ok) {
      showToast({ tone: 'info', title: `${label} copied.` });
    }
  };

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="md"
      surface="dialog"
      title="Set up the browser extension"
      lead="Capture authenticated HTTP traffic in Chrome while browsing a URL target."
      footer={
        <>
          <Button tier="primary" size="lg" onClick={closeFn}>
            Done
          </Button>
          <Button
            tier="secondary"
            size="lg"
            busy={generating}
            disabled={generating}
            onClick={generatePairCode}
          >
            Generate a new code
          </Button>
          <Button tier="link" size="lg" onClick={closeFn}>
            Not now
          </Button>
        </>
      }
    >
      <div className="af-a5-stack">
        <Callout tone="info" compact>
          The manual crawling extension sends requests, responses, headers, and parameters for the active URL target straight to this install.
        </Callout>

        <ol className="af-a10-steps">
          <li className="af-a10-step">
            <span className="af-a10-step-num" aria-hidden="true">1</span>
            <div className="af-a10-step-body">
              <h3 className="af-a10-step-title">Load the extension in Chrome</h3>
              <p className="af-a10-step-desc">
                Open <code>chrome://extensions/</code>, turn on Developer mode, click Load unpacked, and select the <code>extension/</code> folder inside your Ars0n Framework install. See{' '}
                <a
                  href="https://developer.chrome.com/docs/extensions/get-started/tutorial/hello-world#load-unpacked"
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  Chrome unpacked extension guide (developer.chrome.com)
                </a>{' '}
                or check{' '}
                <a
                  href="https://chromewebstore.google.com/"
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  Chrome Web Store (chromewebstore.google.com)
                </a>
                .
              </p>
              <div className="af-a10-code-row">
                <code>ars0n-framework-v2/extension/</code>
                <Button tier="secondary" size="sm" onClick={() => handleCopy('chrome://extensions/', 'Extensions URL')}>
                  Copy URL
                </Button>
              </div>
            </div>
          </li>

          <li className="af-a10-step">
            <span className="af-a10-step-num" aria-hidden="true">2</span>
            <div className="af-a10-step-body">
              <h3 className="af-a10-step-title">Check the framework URL</h3>
              <p className="af-a10-step-desc">
                Click the Ars0n Framework icon in your Chrome toolbar. If Connection Settings shows another address, paste this one.
              </p>
              <div className="af-a10-code-row">
                <code>{serverUrl}</code>
                <Button tier="secondary" size="sm" onClick={() => handleCopy(serverUrl, 'Framework URL')}>
                  Copy URL
                </Button>
              </div>
            </div>
          </li>

          <li className="af-a10-step">
            <span className="af-a10-step-num" aria-hidden="true">3</span>
            <div className="af-a10-step-body">
              <h3 className="af-a10-step-title">Reload this page once</h3>
              <p className="af-a10-step-desc">
                The extension then connects itself to the account you are signed in with. You need this code only if you use the extension in another browser.
              </p>
              {pairError ? (
                <Callout tone="warning" compact>
                  {pairError} You can also create a token under Account security.
                </Callout>
              ) : pairCodeData ? (
                <>
                  <div className="af-a10-code-row">
                    <code>{pairCodeData.code}</code>
                    <div className="af-a5-inline">
                      <span className="af-a5-hint af-tabular">
                        {isExpired ? 'Expired' : `Expires in ${formatCountdown(remainingMs)}`}
                      </span>
                      <Button
                        tier="secondary"
                        size="sm"
                        disabled={isExpired}
                        onClick={() => handleCopy(pairCodeData.code, 'Pairing code')}
                      >
                        Copy code
                      </Button>
                    </div>
                  </div>
                  <Callout tone={isExpired ? 'warning' : 'info'} compact>
                    {isExpired
                      ? 'This code expired. Click Generate a new code below.'
                      : 'Shown once. Codes expire after 5 minutes and create an extension token in Account security.'}
                  </Callout>
                </>
              ) : (
                <div className="af-a5-hint">Generating pairing code...</div>
              )}
            </div>
          </li>

          <li className="af-a10-step">
            <span className="af-a10-step-num" aria-hidden="true">4</span>
            <div className="af-a10-step-body">
              <h3 className="af-a10-step-title">Start capturing traffic</h3>
              <p className="af-a10-step-desc">
                Click Start recording in the extension popup, then Open target on the Manual crawling card of your URL target.
              </p>
            </div>
          </li>
        </ol>
      </div>
    </AppModal>
  );
}
