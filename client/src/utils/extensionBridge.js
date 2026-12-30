// The browser extension has a script on this page and passes these messages on.
const FRAMEWORK_MESSAGE = '__ars0n_framework__';
const ANSWER_MS = 350;

// Opens a target in a new tab. While the extension records this target with Deep Capture it opens the tab
// itself, because it has to be connected to the tab before the first request. In any other case, and
// without the extension, the tab opens the usual way.
export function openTargetUrl(url, scopeTargetId) {
  return new Promise((resolve) => {
    let timer = null;
    const finish = (byExtension) => {
      clearTimeout(timer);
      window.removeEventListener('message', onMessage);
      if (!byExtension) window.open(url, '_blank', 'noopener,noreferrer');
      resolve(byExtension);
    };
    const onMessage = ({ source, data }) => {
      if (source !== window || data?.__ars0n !== FRAMEWORK_MESSAGE || data.action !== 'openTargetResult') return;
      finish(Boolean(data.opened));
    };
    window.addEventListener('message', onMessage);
    timer = setTimeout(() => finish(false), ANSWER_MS);
    // After "until" the extension leaves it to this page, so there are never two tabs.
    window.postMessage(
      { __ars0n: FRAMEWORK_MESSAGE, action: 'openTarget', url, scopeTargetId, until: Date.now() + ANSWER_MS - 50 },
      window.location.origin
    );
  });
}
