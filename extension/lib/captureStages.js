// The webRequest lifecycle stages, as pure functions over a pending record.
//
// Chrome reports a request that redirects once as two requests under ONE requestId:
//
//   onBeforeRequest -> onSendHeaders -> onHeadersReceived -> onBeforeRedirect
//     -> onBeforeRequest -> onSendHeaders -> onHeadersReceived -> onCompleted
//
// The record is therefore closed at onBeforeRedirect, with the redirect's own status, headers and
// cookies, and the stages that follow start a new record for the destination. Sharing one record
// lost the login's 302 and its Set-Cookie, and the page after the login was never stored.

// applyRequestBodyStage records the parsed body. An empty parse never overwrites a body an earlier
// stage recorded.
export function applyRequestBodyStage(record, parsed) {
  if (!record) return record;
  if (parsed && parsed.text) record.postData = parsed.text;
  if (parsed && parsed.formData) record.formData = parsed.formData;
  return record;
}

export function applyRequestHeadersStage(record, headers) {
  if (!record) return record;
  record.headers = headers || {};
  return record;
}

// closeRedirectHop finishes a record with the redirect that answered it. The chain holds this one
// hop, because the framework draws its flow graph from the pairs in it.
export function closeRedirectHop(record, details, responseHeaders) {
  if (!record) return record;
  record.statusCode = details.statusCode;
  record.responseHeaders = responseHeaders || {};
  record.redirectChain = [{ location: details.redirectUrl, statusCode: details.statusCode, from: details.url }];
  return record;
}

// isBrowserRedirect tells a redirect Chrome made up itself, such as the upgrade to https for a host on
// its HSTS list. No server sent it, so it is not a request worth storing.
export function isBrowserRedirect(details) {
  return /internal redirect/i.test((details && details.statusLine) || '');
}

// methodAfterRedirect is the method the browser uses for the next hop.
export function methodAfterRedirect(statusCode, method) {
  if (statusCode === 303) return method === 'HEAD' ? 'HEAD' : 'GET';
  if ((statusCode === 301 || statusCode === 302) && method === 'POST') return 'GET';
  return method;
}

// isPageLoad tells the page of a whole tab, answered, from everything a page loads. A redirect is not one:
// nothing was shown there.
export function isPageLoad(record) {
  return record.resourceType === 'main_frame'
    && (!record.frameType || record.frameType === 'outermost_frame')
    && typeof record.tabId === 'number' && record.tabId >= 0
    && isPageAnswer(record);
}

// A download answers a click too, but no page of that host was opened.
export function isPageAnswer(record) {
  const { statusCode, responseHeaders } = record;
  return !record.error && statusCode >= 200 && ![301, 302, 303, 307, 308].includes(statusCode)
    && !/^\s*attachment/i.test((responseHeaders || {})['content-disposition'] || '');
}

// isPreload tells a page Chrome loads before anybody opened it.
export function isPreload(record) {
  const purpose = [record.headers['sec-purpose'], record.headers.purpose].join(' ');
  return record.documentLifecycle === 'prerender' || /prefetch|prerender/i.test(purpose);
}

export function withoutFragment(url) {
  return String(url || '').split('#')[0];
}

// splitRedirectedHook divides what the page hook saw of a redirected fetch. The page made the first
// request and was given the last answer, so the two halves belong to two different stored requests.
// methods maps a redirect destination to the method the browser used for it.
export function splitRedirectedHook(record, methods) {
  const { finalUrl, ...own } = record;
  const destination = withoutFragment(finalUrl);
  if (!destination || destination === withoutFragment(own.url)) return [own];
  return [
    {
      ...own,
      statusCode: 0,
      responseHeaders: {},
      responseBody: '',
      responseBodyTruncated: false,
      responseBodyBlob: null,
      mimeType: '',
    },
    {
      ...own,
      url: finalUrl,
      method: methods.get(destination) || 'GET',
      headers: {},
      postData: '',
      formData: null,
      requestBodyTruncated: false,
    },
  ];
}
