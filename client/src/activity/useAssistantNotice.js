import { useEffect, useRef } from 'react';
import { dismissToast, showToast } from '../components/ui';
import { readOpenByItself } from './aiModePreference';

const QUIET_MS = 10 * 60 * 1000;
const KEY = 'ars0n.aiMode.lastNotice';
export const ASSISTANT_TOAST_ID = 'assistant-working';

/** AI mode calls this: the offer to open it is done. */
export const dismissAssistantNotice = () => dismissToast(ASSISTANT_TOAST_ID);

function readLast() {
  try { return Number(window.sessionStorage.getItem(KEY)) || 0; } catch { return 0; }
}

// Leaving the page must never cost someone what they are typing or an open window.
function personIsBusy() {
  if (document.hidden || document.querySelector('.modal.show, [role="dialog"]')) return true;
  const el = document.activeElement;
  return Boolean(el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName)));
}

/**
 * When an AI assistant starts working, open AI mode, or offer it when the person has not asked for
 * that or is in the middle of something. Once per working session: again only after ten quiet minutes.
 */
export default function useAssistantNotice(assistant, navigate) {
  const working = Boolean(assistant);
  const navigateRef = useRef(navigate);
  navigateRef.current = navigate;
  const lastEventAt = assistant?.last_event_at || '';

  useEffect(() => {
    if (!working) return;
    const quietFor = Date.now() - readLast();
    try { window.sessionStorage.setItem(KEY, String(Date.now())); } catch { /* storage is off */ }
    if (quietFor < QUIET_MS || window.location.hash.startsWith('#/ai')) return;
    const open = () => navigateRef.current?.('#/ai');
    if (readOpenByItself() && !personIsBusy()) {
      open();
      return;
    }
    showToast({
      id: ASSISTANT_TOAST_ID,
      variant: 'info',
      title: 'An AI assistant is working',
      message: 'Watch each step it takes in AI mode.',
      duration: 10000,
      action: { label: 'Open AI mode', onClick: open },
    });
  }, [working, lastEventAt]);
}
