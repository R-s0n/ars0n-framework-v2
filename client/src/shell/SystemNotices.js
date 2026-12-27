import React, { useEffect, useState } from 'react';
import { Callout } from '../components/ui';
import { useAuth } from '../contexts/AuthContext';
import { DATABASE_DOWN_TEXT } from '../utils/authClient';
import { serializeHashRoute } from './useHashRoute';

const KEY_DOC_HREF = serializeHashRoute({ view: 'docs', sectionId: 'security/how-secrets-are-stored' });

// What an admin has to know and do, for one or several secrets, with and without a working key.
function keyNoticeText(count, keyLoaded) {
  const one = count === 1;
  const cannotBeRead = `${one ? '1 saved secret' : `${count} saved secrets`} cannot be read.`;
  const wayBack =
    `${one ? 'It is' : 'They are'} still in the database. Put the key ${one ? 'it was' : 'they were'} saved with ` +
    'in the .env file as ARS0N_MASTER_KEY and start the framework again.';
  if (keyLoaded) {
    return { title: cannotBeRead, text: `${wayBack} If that key is lost, replace ${one ? 'it with a new one' : 'them with new ones'}.` };
  }
  const title = 'The encryption key is missing or cannot be used.';
  const noNewOnes = 'No key or password can be saved until this is fixed.';
  if (count === 0) return { title, text: `${noNewOnes} The api log says why.` };
  return { title, text: `${noNewOnes} ${cannotBeRead} ${wayBack} If that key is lost, put a new one there.` };
}

function EncryptionKeyNotice({ status, onDismiss }) {
  const unreadable = status.unreadable || [];
  const { title, text } = keyNoticeText(unreadable.length, status.key_loaded);

  return (
    <Callout
      tone="warning"
      title={title}
      onDismiss={onDismiss}
      action={
        <a className="af-ui-btn af-ui-btn--link af-ui-btn--sm" href={KEY_DOC_HREF}>
          What to do
        </a>
      }
      detailsLabel="View list"
      hideDetailsLabel="Hide list"
      details={
        unreadable.length > 0 ? (
          <ul className="mb-0">
            {unreadable.map((secret, i) => (
              <li key={i}>
                {secret.kind}: {secret.name}
              </li>
            ))}
          </ul>
        ) : null
      }
    >
      {text}
    </Callout>
  );
}

/** What is wrong with the installation itself, above the page. */
export default function SystemNotices({ settingsOpen = false }) {
  const { isAdmin, databaseDown } = useAuth();
  const [keyStatus, setKeyStatus] = useState(null);
  const [dismissed, setDismissed] = useState(false);

  // Asked again when Settings closes, because a key can be replaced or deleted there.
  useEffect(() => {
    if (!isAdmin || settingsOpen || databaseDown) return undefined;
    let current = true;
    (async () => {
      try {
        const res = await fetch('/api/encryption-status');
        const status = res.ok ? await res.json() : null;
        if (current && status) setKeyStatus(status);
      } catch {
        // The api log lists the same secrets at every start.
      }
    })();
    return () => {
      current = false;
    };
  }, [isAdmin, settingsOpen, databaseDown]);

  const keyProblem =
    isAdmin && !dismissed && keyStatus && (keyStatus.key_loaded === false || keyStatus.unreadable?.length > 0);
  if (!databaseDown && !keyProblem) return null;

  return (
    <div className="af-shell-notices">
      {databaseDown && <Callout tone="warning">{DATABASE_DOWN_TEXT}</Callout>}
      {keyProblem && <EncryptionKeyNotice status={keyStatus} onDismiss={() => setDismissed(true)} />}
    </div>
  );
}
