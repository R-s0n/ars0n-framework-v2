import React, { useState, useEffect, useMemo, memo, useCallback } from 'react';
import {
  AppModal,
  Button,
  DataTable,
  HttpStatusCode,
  InlineConfirm,
  MetricGrid,
  SeverityBadge,
  showToast,
  standardRowActions,
} from './ui';
import { ALL_SERVERS_GONE, NoLongerLiveSwitch, isNoLongerLive, renderServerUrl } from './NoLongerLive';
import { urlTargetKey } from '../data/targetTypes';
import { addChildScopeTarget } from '../utils/addChildTarget';
import { formatBytes, countOf, formatCount } from '../utils/formatters';
import { useOptionalWorkspace } from '../workspace/WorkspaceContext';

const INTERESTING_PATH_PATTERNS = [
  { pattern: /\/admin/i, label: 'admin panel' },
  { pattern: /\/api\//i, label: 'API endpoint' },
  { pattern: /\/login/i, label: 'login page' },
  { pattern: /\/backup/i, label: 'backup path' },
  { pattern: /\/config/i, label: 'config path' },
  { pattern: /\/upload/i, label: 'upload endpoint' },
  { pattern: /\/debug/i, label: 'debug endpoint' },
  { pattern: /\/swagger/i, label: 'Swagger/API docs' },
  { pattern: /\/graphql/i, label: 'GraphQL endpoint' },
  { pattern: /\/phpinfo/i, label: 'phpinfo page' },
  { pattern: /\/\.env/i, label: '.env exposure' },
  { pattern: /\/wp-admin/i, label: 'WordPress admin' },
  { pattern: /\/phpmyadmin/i, label: 'phpMyAdmin' },
  { pattern: /\/actuator/i, label: 'Spring Actuator' },
  { pattern: /\/console/i, label: 'console endpoint' },
  { pattern: /\/\.git/i, label: '.git exposure' },
  { pattern: /\/\.svn/i, label: '.svn exposure' },
  { pattern: /\/wp-json/i, label: 'WordPress REST API' },
  { pattern: /\/wp-content/i, label: 'WordPress content' },
  { pattern: /\/cgi-bin/i, label: 'CGI-BIN' },
  { pattern: /\/server-status/i, label: 'server-status' },
  { pattern: /\/server-info/i, label: 'server-info' },
  { pattern: /\/dashboard/i, label: 'dashboard' },
  { pattern: /\/portal/i, label: 'portal' },
  { pattern: /\/register/i, label: 'registration page' },
  { pattern: /\/signup/i, label: 'signup page' },
  { pattern: /\/reset/i, label: 'password reset' },
  { pattern: /\/token/i, label: 'token endpoint' },
  { pattern: /\/oauth/i, label: 'OAuth endpoint' },
  { pattern: /\/callback/i, label: 'callback endpoint' },
  { pattern: /\/webhook/i, label: 'webhook endpoint' },
];

const SUBDOMAIN_TAKEOVER_SERVICES = [
  'github.io', 'githubusercontent', 'bitbucket.io', 's3.amazonaws.com',
  'storage.googleapis', 'blob.core.windows', 'azurewebsites.net',
  'cloudfront.net', 'herokuapp.com', 'fly.dev', 'netlify.app',
  'vercel.app', 'pages.dev', 'surge.sh', 'shopify.com', 'wpengine.com',
  'cargo.site', 'unbouncepages.com', 'fastly.net', 'ghost.io',
  'myshopify.com', 'zendesk.com', 'readme.io', 'bitbucket.org',
  'wordpress.com', 'tumblr.com', 'feedpress.me', 'ghost.org',
  'helpjuice.com', 'helpscoutdocs.com', 'statuspage.io', 'teamwork.com',
  'thinkific.com', 'tictail.com', 'uservoice.com',
];

const NON_STANDARD_PORT_PATTERN = /:(808[0-9]|8443|8888|9090|9000|3000|4000|5000|8000|8001|8008|9100|9200|9300|4848|7547|2082|2083|2086|2087|2095|2096|40000|60000)\b/;

const RFC1918_PATTERN = /\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/;

const VERSION_IN_SERVER_PATTERN = /\d+\.\d+/;

const DEFAULT_PAGE_TITLES = [
  'welcome to nginx', 'apache2 default page', 'apache2 ubuntu default page',
  'iis windows server', 'test page for the nginx', 'test page for the apache',
  'it works!', 'default web site page', 'welcome to openresty',
  'default page', 'placeholder page', 'coming soon', 'under construction',
];

const CMS_TECHNOLOGIES = ['wordpress', 'drupal', 'joomla', 'magento', 'shopify', 'woocommerce', 'typo3', 'umbraco', 'sitecore', 'kentico'];
const API_TECHNOLOGIES = ['graphql', 'swagger', 'openapi', 'rest', 'grpc', 'soap', 'odata', 'json-api', 'fastapi', 'django-rest'];
const PHP_INDICATORS = ['php', 'laravel', 'symfony', 'codeigniter', 'yii', 'cakephp', 'slim', 'lumen'];
const JAVA_INDICATORS = ['java', 'spring', 'tomcat', 'struts', 'jsf', 'wildfly', 'jboss', 'glassfish', 'jetty', 'weblogic', 'websphere'];
const NODE_INDICATORS = ['node.js', 'express', 'next.js', 'nuxt', 'koa', 'fastify', 'nest.js', 'meteor', 'sails'];

const PRIORITY_LEVELS = [
  { threshold: 200, label: 'Critical', variant: 'danger' },
  { threshold: 100, label: 'High', variant: 'danger' },
  { threshold: 40, label: 'Medium', variant: 'warning' },
  { threshold: 0, label: 'Low', variant: 'secondary' },
];

const SSO_WALL_INDICATORS = [
  { test: /okta\.com|oktacdn\.com|okta-signin-widget/i, name: 'Okta' },
  { test: /auth0\.com|auth0-lock/i, name: 'Auth0' },
  { test: /login\.microsoftonline\.com|login\.microsoft\.com|microsoftonline/i, name: 'Microsoft/Azure AD' },
  { test: /accounts\.google\.com\/o\/oauth|accounts\.google\.com\/signin/i, name: 'Google SSO' },
  { test: /onelogin\.com/i, name: 'OneLogin' },
  { test: /pingidentity\.com|pingone\.com|pingfederate/i, name: 'Ping Identity' },
  { test: /duosecurity\.com|duo\.com\/frame/i, name: 'Duo Security' },
  { test: /forgerock\.com|forgerock\.io/i, name: 'ForgeRock' },
  { test: /keycloak/i, name: 'Keycloak' },
  { test: /cognito.*amazon|amazoncognito/i, name: 'AWS Cognito' },
  { test: /sailpoint\.com/i, name: 'SailPoint' },
  { test: /cyberark\.com|idaptive\.com/i, name: 'CyberArk' },
  { test: /centrify\.com/i, name: 'Centrify' },
  { test: /sso\..*\.com\/|\/adfs\/ls|\/adfs\/oauth/i, name: 'ADFS/SSO' },
];

const SSO_TITLE_PATTERNS = [
  { test: /sign in.*okta|okta.*sign in/i, name: 'Okta' },
  { test: /sign in.*microsoft|microsoft.*sign in/i, name: 'Microsoft SSO' },
  { test: /auth0/i, name: 'Auth0' },
  { test: /single sign.on|sso login/i, name: 'SSO' },
  { test: /onelogin/i, name: 'OneLogin' },
  { test: /ping identity|pingone/i, name: 'Ping Identity' },
];

const CATEGORY_VARIANTS = {
  ssl: 'danger',
  status: 'warning',
  auth: 'success',
  input: 'info',
  cors: 'warning',
  disclosure: 'danger',
  tech: 'info',
  crawl: 'primary',
  fuzz: 'primary',
  infra: 'secondary',
  dns: 'danger',
  ssowall: 'secondary',
};

const CATEGORY_ICONS = {
  ssl: 'bi-shield-exclamation',
  status: 'bi-hash',
  auth: 'bi-person-lock',
  input: 'bi-input-cursor-text',
  cors: 'bi-shield-lock',
  disclosure: 'bi-eye',
  tech: 'bi-cpu',
  crawl: 'bi-diagram-3',
  fuzz: 'bi-braces',
  infra: 'bi-hdd-network',
  dns: 'bi-globe',
  ssowall: 'bi-door-closed',
};

const parseKatanaURLs = (katanaResults) => {
  if (!katanaResults) return [];
  if (Array.isArray(katanaResults)) return katanaResults.filter(Boolean);
  if (typeof katanaResults === 'string' && katanaResults.trim()) {
    try {
      const parsed = JSON.parse(katanaResults);
      return Array.isArray(parsed) ? parsed.filter(Boolean) : [];
    } catch {
      return katanaResults.split('\n').filter(l => l.trim());
    }
  }
  return [];
};

const parseFfufEndpoints = (ffufResults) => {
  if (!ffufResults) return [];
  if (typeof ffufResults === 'object' && !Array.isArray(ffufResults)) return ffufResults.endpoints || [];
  if (typeof ffufResults === 'string' && ffufResults.trim()) {
    try {
      const parsed = JSON.parse(ffufResults);
      return parsed.endpoints || [];
    } catch {}
  }
  return [];
};

const parseHeaders = (httpResponseHeaders) => {
  try {
    if (typeof httpResponseHeaders === 'string' && httpResponseHeaders.trim()) {
      return JSON.parse(httpResponseHeaders);
    }
    if (httpResponseHeaders && typeof httpResponseHeaders === 'object') {
      return httpResponseHeaders;
    }
  } catch {}
  return null;
};

const getResponseBody = (targetURL) => {
  try {
    if (typeof targetURL.http_response === 'string') return targetURL.http_response;
    if (targetURL.http_response && targetURL.http_response.String) return targetURL.http_response.String;
  } catch {}
  return '';
};

// G1.3: resolve a screenshot to a renderable src without shipping base64 inline. Prefers an
// inline base64 blob if present (back-compat), otherwise points at the on-demand endpoint when
// the list flagged has_screenshot. The ROI list fetch now drops screenshots, so this is the
// has_screenshot path in practice.
const getScreenshotSrc = (targetURL) => {
  if (targetURL.screenshot) return `data:image/png;base64,${targetURL.screenshot}`;
  if (targetURL.has_screenshot && targetURL.id) return `/api/api/target-urls/${targetURL.id}/screenshot`;
  return null;
};

const getHeaderValue = (headers, name) => {
  if (!headers) return null;
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === name.toLowerCase()) {
      const val = headers[key];
      if (Array.isArray(val)) return val.join(', ');
      return String(val);
    }
  }
  return null;
};

const getAllHeaderValues = (headers, name) => {
  if (!headers) return [];
  const results = [];
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === name.toLowerCase()) {
      const val = headers[key];
      if (Array.isArray(val)) results.push(...val.map(String));
      else results.push(String(val));
    }
  }
  return results;
};

const findInterestingPaths = (urlList) => {
  const matched = [];
  const seen = new Set();
  for (const urlStr of urlList) {
    for (const { pattern, label } of INTERESTING_PATH_PATTERNS) {
      if (!seen.has(label) && pattern.test(urlStr)) {
        matched.push(label);
        seen.add(label);
      }
    }
  }
  return matched;
};

const techListMatchesAny = (technologies, indicators) => {
  const techLower = technologies.map(t => (typeof t === 'string' ? t : '').toLowerCase());
  return indicators.some(ind => techLower.some(t => t.includes(ind)));
};

export const calculateROIScore = (targetURL) => {
  let score = 0;
  const breakdown = [];

  // A hidden server shows its page only when it is asked for the name in its certificate. That page is the
  // one to judge, not the 404 its address gives.
  const page = targetURL.by_name_page || targetURL;
  const clues = Array.isArray(targetURL.clues) ? targetURL.clues : [];

  const statusCode = page.status_code;
  if (statusCode >= 200 && statusCode < 300) {
    score += 15;
    breakdown.push({ label: `HTTP ${statusCode} - fully accessible application`, points: 15, category: 'status' });
  } else if (statusCode === 301 || statusCode === 302 || statusCode === 307 || statusCode === 308) {
    score += 5;
    breakdown.push({ label: `HTTP ${statusCode} - redirect (open redirect potential)`, points: 5, category: 'status' });
  } else if (statusCode === 401 || statusCode === 403) {
    score += 10;
    breakdown.push({ label: `HTTP ${statusCode} - auth-gated (bypass potential)`, points: 10, category: 'status' });
  } else if (statusCode >= 500 && statusCode < 600) {
    score += 5;
    breakdown.push({ label: `HTTP ${statusCode} - server error (info disclosure potential)`, points: 5, category: 'status' });
  }

  const headers = parseHeaders(page.http_response_headers);
  const body = getResponseBody(page);
  const bodyLower = body.toLowerCase();

  if (body) {
    const hasPasswordInput = /<input[^>]*type\s*=\s*["']password["'][^>]*>/i.test(body);
    const hasLoginForm = /(<form[^>]*(?:login|signin|sign-in|auth|log-in)[^>]*>|<form[^>]*>[\s\S]{0,2000}type\s*=\s*["']password["'])/i.test(body);
    if (hasPasswordInput || hasLoginForm) {
      score += 25;
      breakdown.push({ label: 'Login/authentication form detected', points: 25, category: 'auth' });
    }

    const oauthPatterns = ['/oauth', '/openid', '/saml', '/authorize', '/callback', '/sso', 'oauth2', 'openid-connect'];
    const foundOAuth = oauthPatterns.find(p => bodyLower.includes(p));
    if (foundOAuth) {
      score += 10;
      breakdown.push({ label: `OAuth/SSO indicator found (${foundOAuth})`, points: 10, category: 'auth' });
    }

    const formCount = (body.match(/<form[\s>]/gi) || []).length;
    if (formCount > 0) {
      score += 10;
      breakdown.push({ label: `${formCount} HTML form${formCount > 1 ? 's' : ''} detected (XSS/CSRF/injection vectors)`, points: 10, category: 'input' });
    }

    const fileUploadCount = (body.match(/<input[^>]*type\s*=\s*["']file["'][^>]*>/gi) || []).length;
    if (fileUploadCount > 0) {
      score += 20;
      breakdown.push({ label: `File upload input detected (unrestricted upload / RCE potential)`, points: 20, category: 'input' });
    }

    const hiddenInputCount = (body.match(/<input[^>]*type\s*=\s*["']hidden["'][^>]*>/gi) || []).length;
    if (hiddenInputCount >= 2) {
      score += 8;
      breakdown.push({ label: `${hiddenInputCount} hidden input fields (IDOR / parameter tampering)`, points: 8, category: 'input' });
    }

    const textInputCount = (body.match(/<(input[^>]*type\s*=\s*["']text["'][^>]*|textarea[\s>])/gi) || []).length;
    if (textInputCount > 0) {
      score += 5;
      breakdown.push({ label: `${textInputCount} text input${textInputCount > 1 ? 's' : ''} (XSS / injection vectors)`, points: 5, category: 'input' });
    }

    const stackTracePatterns = [
      { test: /Traceback \(most recent call last\)/i, name: 'Python traceback' },
      { test: /at (com|org|net|io)\.[a-zA-Z]/i, name: 'Java stack trace' },
      { test: /Exception in thread/i, name: 'Java exception' },
      { test: /Fatal error:.*in \/.*on line \d+/i, name: 'PHP fatal error' },
      { test: /Parse error:.*in \/.*on line \d+/i, name: 'PHP parse error' },
      { test: /Warning:.*in \/.*on line \d+/i, name: 'PHP warning with path' },
      { test: /System\.(\w+)Exception/i, name: '.NET exception' },
    ];
    const foundTrace = stackTracePatterns.find(p => p.test.test(body));
    if (foundTrace) {
      score += 15;
      breakdown.push({ label: `Stack trace / error details exposed (${foundTrace.name})`, points: 15, category: 'disclosure' });
    }

    const debugPatterns = [
      { test: /DJANGO_SETTINGS_MODULE/i, name: 'Django debug settings' },
      { test: /Whoops!.*php/i, name: 'Laravel/Whoops debug page' },
      { test: /FLASK_DEBUG|FLASK_ENV.*development/i, name: 'Flask debug mode' },
      { test: /Ruby on Rails.*debug/i, name: 'Rails debug' },
      { test: /X-Debug-Token/i, name: 'Symfony debug toolbar' },
    ];
    const foundDebug = debugPatterns.find(p => p.test.test(body));
    if (foundDebug) {
      score += 15;
      breakdown.push({ label: `Debug mode active (${foundDebug.name})`, points: 15, category: 'disclosure' });
    }

    const envPatterns = [
      { test: /AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY/i, name: 'AWS credentials' },
      { test: /SECRET_KEY\s*[=:]/i, name: 'SECRET_KEY' },
      { test: /API_KEY\s*[=:]/i, name: 'API_KEY' },
      { test: /DATABASE_URL\s*[=:]/i, name: 'DATABASE_URL' },
      { test: /MONGO_URI|MONGODB_URI/i, name: 'MongoDB connection string' },
      { test: /REDIS_URL|REDIS_HOST/i, name: 'Redis connection' },
      { test: /PRIVATE_KEY|RSA PRIVATE KEY/i, name: 'Private key' },
    ];
    const foundEnv = envPatterns.find(p => p.test.test(body));
    if (foundEnv) {
      score += 20;
      breakdown.push({ label: `Environment variable / secret leak (${foundEnv.name})`, points: 20, category: 'disclosure' });
    }

    const commentCount = (body.match(/<!--/g) || []).length;
    if (commentCount >= 3) {
      score += 5;
      breakdown.push({ label: `${commentCount} HTML comments (developer notes, internal URLs)`, points: 5, category: 'disclosure' });
    }

    if (RFC1918_PATTERN.test(body)) {
      score += 10;
      breakdown.push({ label: 'Internal IP address disclosed in response body', points: 10, category: 'disclosure' });
    }
  }

  if (headers && Object.keys(headers).length > 0) {
    const setCookieValues = getAllHeaderValues(headers, 'set-cookie');
    if (setCookieValues.length > 0) {
      score += 15;
      breakdown.push({ label: `Session cookies set (${setCookieValues.length} Set-Cookie header${setCookieValues.length > 1 ? 's' : ''})`, points: 15, category: 'auth' });

      const missingHttpOnly = setCookieValues.some(c => !c.toLowerCase().includes('httponly'));
      if (missingHttpOnly) {
        score += 10;
        breakdown.push({ label: 'Cookie missing HttpOnly flag (XSS session hijack)', points: 10, category: 'auth' });
      }

      const missingSecure = setCookieValues.some(c => !c.toLowerCase().includes('secure'));
      if (missingSecure) {
        score += 5;
        breakdown.push({ label: 'Cookie missing Secure flag (session leak over HTTP)', points: 5, category: 'auth' });
      }

      const missingSameSite = setCookieValues.some(c => !c.toLowerCase().includes('samesite'));
      if (missingSameSite) {
        score += 8;
        breakdown.push({ label: 'Cookie missing SameSite attribute (CSRF potential)', points: 8, category: 'auth' });
      }
    }

    const jwtInCookie = setCookieValues.some(c => /jwt|token/i.test(c.split('=')[0]));
    const authHeader = getHeaderValue(headers, 'authorization');
    const wwwAuth = getHeaderValue(headers, 'www-authenticate');
    if (jwtInCookie || (authHeader && authHeader.toLowerCase().includes('bearer')) || (wwwAuth && wwwAuth.toLowerCase().includes('bearer'))) {
      score += 15;
      breakdown.push({ label: 'JWT / Bearer token authentication detected', points: 15, category: 'auth' });
    }

    const acao = getHeaderValue(headers, 'access-control-allow-origin');
    if (acao) {
      if (acao.trim() === '*') {
        score += 20;
        breakdown.push({ label: 'CORS: Access-Control-Allow-Origin: * (cross-origin data theft)', points: 20, category: 'cors' });
      } else if (acao.trim() !== 'null') {
        const acac = getHeaderValue(headers, 'access-control-allow-credentials');
        if (acac && acac.toLowerCase() === 'true') {
          score += 15;
          breakdown.push({ label: 'CORS: reflects origin with credentials (potential origin bypass)', points: 15, category: 'cors' });
        }
      }
    }

    const csp = getHeaderValue(headers, 'content-security-policy');
    if (!csp) {
      score += 10;
      breakdown.push({ label: 'Missing Content-Security-Policy (XSS exploitation easier)', points: 10, category: 'cors' });
    } else {
      const cspLower = csp.toLowerCase();
      if (cspLower.includes("'unsafe-inline'") || cspLower.includes("'unsafe-eval'")) {
        score += 15;
        breakdown.push({ label: `Weak CSP (${cspLower.includes("'unsafe-inline'") ? "unsafe-inline" : ""}${cspLower.includes("'unsafe-inline'") && cspLower.includes("'unsafe-eval'") ? " + " : ""}${cspLower.includes("'unsafe-eval'") ? "unsafe-eval" : ""}) - XSS despite CSP`, points: 15, category: 'cors' });
      }
    }

    const xfo = getHeaderValue(headers, 'x-frame-options');
    const cspFrameAncestors = csp && csp.toLowerCase().includes('frame-ancestors');
    if (!xfo && !cspFrameAncestors) {
      score += 10;
      breakdown.push({ label: 'Missing X-Frame-Options + no CSP frame-ancestors (clickjacking)', points: 10, category: 'cors' });
    }

    const xPoweredBy = getHeaderValue(headers, 'x-powered-by');
    if (xPoweredBy) {
      score += 5;
      breakdown.push({ label: `X-Powered-By header leaks technology: ${xPoweredBy}`, points: 5, category: 'cors' });
    }

    const serverHeader = getHeaderValue(headers, 'server');
    if (serverHeader && VERSION_IN_SERVER_PATTERN.test(serverHeader)) {
      score += 5;
      breakdown.push({ label: `Server header leaks version: ${serverHeader}`, points: 5, category: 'cors' });
    }

    const headersStr = JSON.stringify(headers);
    if (RFC1918_PATTERN.test(headersStr)) {
      score += 10;
      breakdown.push({ label: 'Internal IP address disclosed in response headers', points: 10, category: 'disclosure' });
    }
  }

  if (targetURL.url && targetURL.url.includes('?')) {
    score += 5;
    breakdown.push({ label: 'URL contains query parameters (XSS / SQLi / open redirect test target)', points: 5, category: 'input' });
  }

  const technologies = Array.isArray(targetURL.technologies) ? targetURL.technologies : [];
  if (technologies.length > 0) {
    const techPoints = Math.min(technologies.length * 2, 20);
    score += techPoints;
    breakdown.push({ label: `${technologies.length} ${technologies.length === 1 ? 'technology' : 'technologies'} detected`, points: techPoints, category: 'tech' });

    if (techListMatchesAny(technologies, CMS_TECHNOLOGIES)) {
      score += 15;
      breakdown.push({ label: 'CMS detected (known CVEs, plugin vulns, default creds)', points: 15, category: 'tech' });
    }

    if (techListMatchesAny(technologies, API_TECHNOLOGIES)) {
      score += 15;
      breakdown.push({ label: 'API framework detected (IDOR, broken auth, mass assignment)', points: 15, category: 'tech' });
    }

    if (techListMatchesAny(technologies, PHP_INDICATORS) || /\.php/i.test(targetURL.url || '')) {
      score += 8;
      breakdown.push({ label: 'PHP detected (type juggling, file inclusion, deserialization)', points: 8, category: 'tech' });
    }

    if (techListMatchesAny(technologies, JAVA_INDICATORS)) {
      score += 10;
      breakdown.push({ label: 'Java/Spring detected (deserialization, SpEL injection, Actuator)', points: 10, category: 'tech' });
    }

    if (techListMatchesAny(technologies, NODE_INDICATORS)) {
      score += 5;
      breakdown.push({ label: 'Node.js detected (prototype pollution, SSRF)', points: 5, category: 'tech' });
    }
  }

  const titleLower = (page.title || '').toLowerCase();
  if (DEFAULT_PAGE_TITLES.some(t => titleLower.includes(t))) {
    score += 10;
    breakdown.push({ label: 'Default/unconfigured server page (misconfiguration)', points: 10, category: 'tech' });
  }

  const katanaURLs = parseKatanaURLs(targetURL.katana_results);
  if (katanaURLs.length > 0) {
    const basePoints = Math.min(katanaURLs.length, 25);
    score += basePoints;
    breakdown.push({ label: `${katanaURLs.length} URLs discovered by crawler`, points: basePoints, category: 'crawl' });

    const interestingPaths = findInterestingPaths(katanaURLs);
    if (interestingPaths.length > 0) {
      const pathPoints = Math.min(interestingPaths.length * 10, 50);
      score += pathPoints;
      breakdown.push({ label: `Interesting crawl paths: ${interestingPaths.join(', ')}`, points: pathPoints, category: 'crawl' });
    }

    const paramURLs = katanaURLs.filter(u => u.includes('?'));
    if (paramURLs.length > 0) {
      const paramPoints = Math.min(paramURLs.length, 15);
      score += paramPoints;
      breakdown.push({ label: `${paramURLs.length} crawled URLs with query parameters (injection/XSS targets)`, points: paramPoints, category: 'crawl' });
    }
  }

  const ffufEndpoints = parseFfufEndpoints(targetURL.ffuf_results);
  if (ffufEndpoints.length > 0) {
    const ffufPoints = Math.min(ffufEndpoints.length * 2, 30);
    score += ffufPoints;
    breakdown.push({ label: `${ffufEndpoints.length} hidden endpoints discovered by fuzzer`, points: ffufPoints, category: 'fuzz' });

    const ffufPaths = ffufEndpoints
      .map(e => e.url || e.path || (typeof e === 'string' ? e : ''))
      .filter(Boolean);
    const interestingPaths = findInterestingPaths(ffufPaths);
    if (interestingPaths.length > 0) {
      const pathPoints = Math.min(interestingPaths.length * 10, 50);
      score += pathPoints;
      breakdown.push({ label: `Interesting fuzz paths: ${interestingPaths.join(', ')}`, points: pathPoints, category: 'fuzz' });
    }

    const forbidden = ffufEndpoints.filter(e => e.status === 403);
    if (forbidden.length > 0) {
      const forbiddenPoints = Math.min(forbidden.length * 3, 15);
      score += forbiddenPoints;
      breakdown.push({ label: `${forbidden.length} fuzzed endpoints returned 403 (access control bypass targets)`, points: forbiddenPoints, category: 'fuzz' });
    }
  }

  if (NON_STANDARD_PORT_PATTERN.test(targetURL.url || '')) {
    score += 10;
    breakdown.push({ label: 'Non-standard port (potential dev/staging environment)', points: 10, category: 'infra' });
  }

  const sslChecks = [
    ['has_deprecated_tls', 'Deprecated TLS'],
    ['has_expired_ssl', 'Expired SSL'],
    ['has_mismatched_ssl', 'Mismatched SSL'],
    ['has_revoked_ssl', 'Revoked SSL'],
    ['has_self_signed_ssl', 'Self-Signed SSL'],
    ['has_untrusted_root_ssl', 'Untrusted Root SSL'],
    ['has_wildcard_tls', 'Wildcard TLS'],
  ];
  for (const [field, label] of sslChecks) {
    if (targetURL[field]) {
      score += 15;
      breakdown.push({ label: `SSL: ${label} (poor security hygiene)`, points: 15, category: 'ssl' });
    }
  }

  const cnameRecords = Array.isArray(targetURL.dns_cname_records) ? targetURL.dns_cname_records : [];
  const suspiciousCNAME = cnameRecords.find(cname =>
    SUBDOMAIN_TAKEOVER_SERVICES.some(svc => cname.toLowerCase().includes(svc))
  );
  if (suspiciousCNAME) {
    score += 40;
    breakdown.push({ label: `CNAME to third-party service - subdomain takeover risk (${suspiciousCNAME})`, points: 40, category: 'dns' });
  }

  // The server found these. A clue that is counted already belongs to one of the rules above.
  for (const clue of clues) {
    if (clue.counted === false) {
      score += clue.points;
      breakdown.push({ label: `${clue.label}: ${clue.text}`, points: clue.points, category: 'clue' });
    }
  }

  const urlLower = (targetURL.url || '').toLowerCase();
  let ssoDetected = null;

  const bodyIndicator = body ? SSO_WALL_INDICATORS.find(ind => ind.test.test(body)) : null;
  if (bodyIndicator) ssoDetected = bodyIndicator.name;

  if (!ssoDetected) {
    const titleIndicator = SSO_TITLE_PATTERNS.find(ind => ind.test.test(titleLower));
    if (titleIndicator) ssoDetected = titleIndicator.name;
  }

  if (!ssoDetected) {
    const urlIndicator = SSO_WALL_INDICATORS.find(ind => ind.test.test(urlLower));
    if (urlIndicator) ssoDetected = urlIndicator.name;
  }

  if (!ssoDetected && headers) {
    const locationHeader = getHeaderValue(headers, 'location') || '';
    const headerIndicator = SSO_WALL_INDICATORS.find(ind => ind.test.test(locationHeader));
    if (headerIndicator) ssoDetected = headerIndicator.name;
  }

  // A server with a rare clue is worth a look even when a sign-in service stands in front of it.
  if (ssoDetected && !clues.some((clue) => clue.rare)) {
    const hasCrawlData = parseKatanaURLs(targetURL.katana_results).length > 5;
    const hasFuzzData = parseFfufEndpoints(targetURL.ffuf_results).length > 3;
    const hasRealAppContent = body && (
      (body.match(/<form[\s>]/gi) || []).length > 2 ||
      /<input[^>]*type\s*=\s*["']file["']/i.test(body) ||
      (body.match(/<a\s/gi) || []).length > 20
    );

    if (!hasCrawlData && !hasFuzzData && !hasRealAppContent) {
      const penalty = Math.min(score, 40);
      score -= penalty;
      breakdown.push({ label: `SSO/IdP login wall detected (${ssoDetected}) - no testable attack surface behind auth gate`, points: -penalty, category: 'ssowall' });
    }
  }

  return { score: Math.max(0, Math.round(score)), breakdown };
};

export const getPriorityLevel = (score) => {
  return PRIORITY_LEVELS.find(level => score >= level.threshold) || PRIORITY_LEVELS[PRIORITY_LEVELS.length - 1];
};

const PRIORITY_SEVERITY = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
};

// A row of the report: with its score, and without the page body the score came from.
export const scoreTargetURL = (row) => ({
  ...row,
  http_response: '',
  ...(row.by_name_page && { by_name_page: { ...row.by_name_page, http_response: '' } }),
  _roi: calculateROIScore(row),
  _hasBody: Boolean(getResponseBody(row)),
});

const loadResponseBody = async (id) => {
  const response = await fetch(`/api/api/target-urls/${id}`);
  if (!response.ok) throw new Error(`The server answered ${response.status}.`);
  return getResponseBody(await response.json());
};

const ROIReport = memo(({ show, onHide, targetURLs = [], setTargetURLs, fetchScopeTargets, loading = false, error = null }) => {
  const safeTargetURLs = Array.isArray(targetURLs) ? targetURLs : [];
  const [sortedTargets, setSortedTargets] = useState([]);
  const [isLoading, setIsLoading] = useState(true);
  const [priorityFilter, setPriorityFilter] = useState('');
  const [deletingUrls, setDeletingUrls] = useState(() => new Set());
  const [addingUrls, setAddingUrls] = useState(() => new Set());
  const [existingScopeTargets, setExistingScopeTargets] = useState([]);
  const [drawerDeleteId, setDrawerDeleteId] = useState(null);
  const [footerMeta, setFooterMeta] = useState('');
  const [showGone, setShowGone] = useState(false);

  const shownTargetURLs = useMemo(
    () => (Array.isArray(targetURLs) ? targetURLs : []).filter((u) => showGone || !isNoLongerLive(u)),
    [targetURLs, showGone]
  );
  const goneCount = safeTargetURLs.filter(isNoLongerLive).length;

  const fetchExistingScopeTargets = useCallback(async () => {
    try {
      const response = await fetch('/api/scopetarget/read');
      if (response.ok) {
        const data = await response.json();
        setExistingScopeTargets(Array.isArray(data) ? data : []);
      }
    } catch {
      // Non-blocking lookup
    }
  }, []);

  useEffect(() => {
    if (show) {
      setIsLoading(true);
      setDrawerDeleteId(null);
      fetchExistingScopeTargets();
    } else {
      setIsLoading(true);
    }
  }, [show, fetchExistingScopeTargets]);

  useEffect(() => {
    if (!show || shownTargetURLs.length === 0) {
      setSortedTargets([]);
      setIsLoading(false);
      return undefined;
    }

    let cancelled = false;
    const scored = [];
    const CHUNK_SIZE = 200;

    const scoreInChunks = async () => {
      for (let i = 0; i < shownTargetURLs.length; i += CHUNK_SIZE) {
        if (cancelled) return;
        const end = Math.min(i + CHUNK_SIZE, shownTargetURLs.length);
        for (let j = i; j < end; j += 1) {
          const target = shownTargetURLs[j];
          const { score, breakdown } = target._roi || calculateROIScore(target);
          const priority = getPriorityLevel(score);
          scored.push({
            ...target,
            _score: score,
            _breakdown: breakdown,
            _priority: priority.label,
          });
        }
        await new Promise((resolve) => setTimeout(resolve, 0));
      }
      if (cancelled) return;
      scored.sort((a, b) => b._score - a._score);
      setSortedTargets(scored);
      setIsLoading(false);
    };

    scoreInChunks();
    return () => {
      cancelled = true;
    };
  }, [show, shownTargetURLs]);

  const existingUrlSet = useMemo(() => {
    const s = new Set();
    for (const t of existingScopeTargets) {
      if (t.type === 'URL' && t.scope_target) s.add(urlTargetKey(t.scope_target));
    }
    return s;
  }, [existingScopeTargets]);

  const handleDeleteUrl = useCallback(async (urlId) => {
    if (!urlId || deletingUrls.has(urlId)) return;
    setDeletingUrls((prev) => new Set(prev).add(urlId));
    try {
      const response = await fetch(`/api/api/target-urls/${urlId}`, { method: 'DELETE' });
      if (!response.ok) throw new Error('Failed to delete URL from database');
      const updatedUrls = safeTargetURLs.filter((u) => u.id !== urlId);
      if (setTargetURLs) setTargetURLs(updatedUrls);
      setDrawerDeleteId(null);
      showToast('URL removed from ROI report', 'success');
    } catch (error) {
      showToast(`Failed to delete URL: ${error.message}`, 'danger');
    } finally {
      setDeletingUrls((prev) => {
        const next = new Set(prev);
        next.delete(urlId);
        return next;
      });
    }
  }, [deletingUrls, safeTargetURLs, setTargetURLs]);

  const ws = useOptionalWorkspace();
  const parentId = ws?.activeTarget?.id || null;

  const handleAddAsScopeTarget = useCallback(async (urlObj) => {
    if (!urlObj?.url || addingUrls.has(urlObj.id)) return;
    if (existingUrlSet.has(urlTargetKey(urlObj.url))) {
      showToast(`${urlObj.url} is already a URL scope target`, 'info');
      return;
    }
    setAddingUrls((prev) => new Set(prev).add(urlObj.id));
    try {
      const added = await addChildScopeTarget({
        parentId,
        type: 'URL',
        value: urlObj.url,
      });
      await fetchExistingScopeTargets();
      if (fetchScopeTargets) await fetchScopeTargets();
      if (added) showToast(`Added ${urlObj.url} as a URL scope target`, 'success');
      else showToast(`${urlObj.url} is already a URL scope target`, 'info');
    } catch (error) {
      showToast(`Failed to add ${urlObj.url} as scope target: ${error.message}`, 'danger');
    } finally {
      setAddingUrls((prev) => {
        const next = new Set(prev);
        next.delete(urlObj.id);
        return next;
      });
    }
  }, [addingUrls, existingUrlSet, fetchExistingScopeTargets, fetchScopeTargets, parentId]);

  const priorityCounts = useMemo(() => {
    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    for (const t of sortedTargets) {
      counts[t._priority] = (counts[t._priority] || 0) + 1;
    }
    return counts;
  }, [sortedTargets]);

  const filteredTargets = useMemo(() => {
    if (!priorityFilter) return sortedTargets;
    return sortedTargets.filter((t) => t._priority === priorityFilter);
  }, [sortedTargets, priorityFilter]);

  const columns = useMemo(
    () => [
      {
        key: 'url',
        label: 'URL',
        type: 'url',
        accessor: (t) => t.url || '',
        render: renderServerUrl,
        searchValue: (t) => `${t.url || ''} ${t.title || ''} ${t.web_server || ''} ${(t._breakdown || []).map((b) => b.label).join(' ')}`,
      },
      {
        key: 'score',
        label: 'Score',
        type: 'score',
        accessor: (t) => t._score,
      },
      {
        key: 'priority',
        label: 'Priority',
        type: 'text',
        accessor: (t) => t._priority,
        render: (t) => <SeverityBadge severity={PRIORITY_SEVERITY[t._priority] || 'low'} />,
      },
      {
        key: 'signals',
        label: 'Signals',
        type: 'text',
        accessor: (t) => (t._breakdown || []).length,
        render: (t) => {
          const list = t._breakdown || [];
          const top = list.slice(0, 2).map((b) => b.label).join('; ');
          return (
            <span title={list.map((b) => `${b.points >= 0 ? '+' : ''}${b.points} ${b.label}`).join('\n')}>
              {list.length > 0 ? `${list.length} (${top}${list.length > 2 ? ', ...' : ''})` : '-'}
            </span>
          );
        },
      },
      {
        key: 'status_code',
        label: 'Status',
        type: 'status-code',
        defaultHidden: true,
        accessor: (t) => (t.status_code ? Number(t.status_code) : null),
      },
      {
        key: 'title',
        label: 'Title',
        type: 'text',
        defaultHidden: true,
        accessor: (t) => t.title || '',
      },
    ],
    []
  );

  const detailConfig = useMemo(
    () => ({
      ariaLabel: 'ROI target details',
      render: (t) => {
        const screenshotSrc = getScreenshotSrc(t);
        const headers = parseHeaders(t.http_response_headers) || {};
        const katanaCount = parseKatanaURLs(t.katana_results).length;
        const ffufCount = parseFfufEndpoints(t.ffuf_results).length;
        const techs = Array.isArray(t.technologies) ? t.technologies : [];

        const facts = [
          { label: 'URL', value: t.url || '-', mono: true },
          { label: 'Score', value: String(t._score), mono: true },
          { label: 'Priority', value: <SeverityBadge severity={PRIORITY_SEVERITY[t._priority] || 'low'} /> },
          { label: 'Status', value: <HttpStatusCode code={t.status_code} /> },
          { label: 'Title', value: t.title || '-' },
          { label: 'Server', value: t.web_server || '-' },
        ];

        const sections = [];
        if (screenshotSrc) {
          sections.push({
            key: 'screenshot',
            type: 'image',
            title: 'Screenshot',
            content: { src: screenshotSrc, alt: `Screenshot of ${t.url}` },
          });
        }

        sections.push({
          key: 'breakdown',
          type: 'key-value',
          title: 'Score breakdown',
          content: (t._breakdown || []).length > 0
            ? t._breakdown.map((b) => ({
                label: `${b.points >= 0 ? '+' : ''}${b.points} (${b.category})`,
                value: b.label,
              }))
            : [{ label: 'Signals', value: 'No signals detected yet' }],
        });

        const sslPairs = [
          ['Deprecated TLS', t.has_deprecated_tls],
          ['Expired SSL', t.has_expired_ssl],
          ['Mismatched SSL', t.has_mismatched_ssl],
          ['Revoked SSL', t.has_revoked_ssl],
          ['Self-signed SSL', t.has_self_signed_ssl],
          ['Untrusted root SSL', t.has_untrusted_root_ssl],
          ['Wildcard TLS', t.has_wildcard_tls],
        ].filter(([, flag]) => Boolean(flag));
        if (sslPairs.length > 0) {
          sections.push({
            key: 'ssl',
            type: 'key-value',
            title: 'SSL/TLS issues',
            content: sslPairs.map(([label]) => ({ label, value: 'Detected' })),
          });
        }

        const dnsPairs = [
          ['A', t.dns_a_records],
          ['AAAA', t.dns_aaaa_records],
          ['CNAME', t.dns_cname_records],
          ['MX', t.dns_mx_records],
          ['TXT', t.dns_txt_records],
          ['NS', t.dns_ns_records],
          ['PTR', t.dns_ptr_records],
          ['SRV', t.dns_srv_records],
        ]
          .filter(([, recs]) => Array.isArray(recs) && recs.length > 0)
          .map(([label, recs]) => ({ label, value: recs.join(', '), mono: true }));
        if (dnsPairs.length > 0) {
          sections.push({
            key: 'dns',
            type: 'key-value',
            title: 'DNS analysis',
            content: dnsPairs,
          });
        }

        sections.push({
          key: 'attack-surface',
          type: 'key-value',
          title: 'Attack surface',
          content: [
            { label: 'Crawled URLs (Katana)', value: `${formatCount(katanaCount)} URLs` },
            { label: 'Fuzzed endpoints (ffuf)', value: countOf(ffufCount, 'endpoints') },
            { label: 'Technologies', value: techs.length > 0 ? techs.join(', ') : 'None detected' },
          ],
        });

        const headerPairs = Object.entries(headers).map(([k, v]) => ({
          label: k,
          value: Array.isArray(v) ? v.join(', ') : String(v ?? ''),
          mono: true,
        }));
        if (headerPairs.length > 0) {
          sections.push({
            key: 'headers',
            type: 'key-value',
            title: 'Response headers',
            content: headerPairs,
          });
        }

        if (t._hasBody) {
          sections.push({
            key: 'response',
            type: 'http-response',
            title: 'Response',
            loadKey: t.id,
            load: () => loadResponseBody(t.id),
          });
        }

        const allFields = [
          { label: 'Content length', value: t.content_length ? formatBytes(t.content_length) : '0 B' },
          { label: 'IP address', value: t.ip_address || '-' },
          { label: 'Created', value: t.created_at || '-' },
          { label: 'Updated', value: t.updated_at || '-' },
        ];

        const isAdded = existingUrlSet.has(urlTargetKey(t.url));
        const isDeleting = deletingUrls.has(t.id);
        const showConfirm = drawerDeleteId === t.id;

        return {
          title: t.url || 'Target',
          tone: <SeverityBadge severity={PRIORITY_SEVERITY[t._priority] || 'low'} />,
          facts,
          sections,
          allFields,
          footer: showConfirm ? (
            <InlineConfirm
              tone="danger"
              title="Delete this URL?"
              body="This removes the target URL and its captured metadata. This cannot be undone."
              confirmLabel="Delete URL"
              pendingLabel="Deleting…"
              pending={isDeleting}
              onConfirm={() => handleDeleteUrl(t.id)}
              onCancel={() => setDrawerDeleteId(null)}
            />
          ) : (
            <>
              <Button
                tier="primary"
                size="sm"
                disabled={isAdded || addingUrls.has(t.id)}
                onClick={() => handleAddAsScopeTarget(t)}
              >
                {isAdded ? 'Scope target added' : 'Add as scope target'}
              </Button>
              <Button tier="secondary" size="sm" onClick={() => setDrawerDeleteId(t.id)}>
                Delete
              </Button>
            </>
          ),
        };
      },
    }),
    [existingUrlSet, addingUrls, deletingUrls, drawerDeleteId, handleAddAsScopeTarget, handleDeleteUrl]
  );

  const rowActions = useMemo(
    () =>
      standardRowActions({
        copy: (t) => t.url,
        url: (t) => t.url,
        onAddScopeTarget: handleAddAsScopeTarget,
        onDelete: (t) => handleDeleteUrl(t.id),
        deleteLabel: 'Delete URL',
        deleteConfirm: (t) => ({
          title: 'Delete this URL?',
          body: `Remove ${t.url} from ROI report? This cannot be undone.`,
          confirmLabel: 'Delete URL',
          tone: 'danger',
        }),
      }),
    [handleAddAsScopeTarget, handleDeleteUrl]
  );

  // The targets have arrived but the first scoring pass is not done yet.
  const isScoring = shownTargetURLs.length > 0 && sortedTargets.length === 0;

  const priorityChips = ['Critical', 'High', 'Medium', 'Low'].map((p) => ({
    key: p,
    label: p,
    count: priorityCounts[p] || 0,
    pressed: priorityFilter === p,
    onToggle: () => setPriorityFilter((prev) => (prev === p ? '' : p)),
  }));

  return (
    <AppModal
      show={show}
      onHide={onHide}
      size="xl"
      title="ROI report"
      lead="Prioritized target URLs ranked by attack surface signals, headers, SSL hygiene, and crawl depth"
      tools={
        <>
          <MetricGrid
            metrics={[
              { label: 'Critical', value: formatCount(priorityCounts.Critical) },
              { label: 'High', value: formatCount(priorityCounts.High) },
              { label: 'Medium', value: formatCount(priorityCounts.Medium) },
              { label: 'Low', value: formatCount(priorityCounts.Low) },
            ]}
          />
          <NoLongerLiveSwitch id="roi-show-gone" count={goneCount} checked={showGone} onChange={setShowGone} />
        </>
      }
      closeInFooter
      footerMeta={footerMeta || countOf(sortedTargets.length, 'targets')}
    >
      <DataTable
        tableId="roi-report"
        noun={{ one: 'target', many: 'targets' }}
        rows={filteredTargets}
        columns={columns}
        columnCap={4}
        density="user"
        status={loading || isLoading || isScoring ? 'loading' : (error ? 'error' : 'ready')}
        error={error?.message}
        rowKey={(t, i) => t.id || `${t.url}-${i}`}
        initialSort={[{ key: 'score', dir: 'desc' }]}
        filter={{
          preset: 'triage',
          placeholder: 'Filter targets, titles, servers or signals\u2026 (-term to exclude)',
          chips: priorityChips,
          hasActiveFilters: Boolean(priorityFilter),
        }}
        hasExternalFilters={Boolean(priorityFilter)}
        onClearExternalFilters={() => setPriorityFilter('')}
        detail={detailConfig}
        rowActions={rowActions}
        copyAccessor={(t) => t.url}
        exportFilename="roi-report"
        onFooterMetaChange={setFooterMeta}
        empty={goneCount > 0 ? ALL_SERVERS_GONE : {
          title: 'No targets to score yet',
          description: 'Capture metadata on live web servers to build the ROI report.',
        }}
      />
    </AppModal>
  );
});

export default ROIReport;
