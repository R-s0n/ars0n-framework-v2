import React, { useEffect, useMemo, useState } from 'react';
import { useAuth } from '../../contexts/AuthContext';
import { maskSecrets } from '../../utils/maskSecrets';
import Button from './Button';

/**
 * Masked command display with admin-only Reveal and Copy (BUILD-SPEC 3.19.1).
 * Always masks secrets by default; Copy copies the masked text unless revealed.
 */
export default function SecretText({
  text = '',
  secretValues = [],
  variant = 'well',
  copyLabel = 'Copy command',
  revealLabel = 'Reveal',
  hideLabel = 'Hide',
  emptyText = 'none',
  canReveal = undefined,
  className = '',
}) {
  const auth = useAuth();
  const [revealed, setRevealed] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setRevealed(false);
  }, [text]);

  useEffect(() => {
    if (!copied) return undefined;
    const t = setTimeout(() => setCopied(false), 1800);
    return () => clearTimeout(t);
  }, [copied]);

  const rawText = text === null || text === undefined ? '' : String(text);
  const { masked, found } = useMemo(
    () => maskSecrets(rawText, { secretValues }),
    [rawText, secretValues]
  );

  const allowReveal = canReveal !== undefined ? Boolean(canReveal) : Boolean(auth?.isAdmin);
  const displayText = revealed && allowReveal ? rawText : masked;
  const hasSecrets = found > 0;

  const handleCopy = async () => {
    if (!displayText) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(displayText);
      }
      setCopied(true);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  };

  if (variant === 'inline') {
    return (
      <span className={`af-secret-inline ${className}`.trim()}>
        <code className="af-mono af-secret-code">{displayText || emptyText}</code>
        {hasSecrets && allowReveal && (
          <Button
            tier="link"
            size="sm"
            className="af-secret-reveal-link"
            onClick={(e) => {
              e.stopPropagation();
              setRevealed((prev) => !prev);
            }}
          >
            {revealed ? hideLabel : revealLabel}
          </Button>
        )}
      </span>
    );
  }

  return (
    <div className={`af-secret-well ${className}`.trim()}>
      <pre className="af-well">{displayText || emptyText}</pre>
      <div className="af-secret-actions">
        {hasSecrets && allowReveal && (
          <Button
            tier="secondary"
            size="sm"
            onClick={() => setRevealed((prev) => !prev)}
          >
            {revealed ? hideLabel : revealLabel}
          </Button>
        )}
        <Button
          tier="secondary"
          size="sm"
          icon={copied ? 'bi-check2' : 'bi-clipboard'}
          disabled={!displayText}
          onClick={handleCopy}
        >
          {copied ? 'Copied' : copyLabel}
        </Button>
      </div>
    </div>
  );
}
