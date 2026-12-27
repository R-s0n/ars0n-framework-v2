import React, { useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import { AppModal, Button, Callout, MasterDetail, PanelHead } from '../components/ui';
import { usePastedDomains } from '../utils/addCompanyDomains';

const LEGAL_FORM = /^(inc|incorporated|llc|llp|ltd|limited|corp|corporation|co|plc|gmbh|ag|sa|srl|sarl|bv|nv|ab|pty)$/;

/** The words of a company name as they stand in its domain: no signs or accents, and no "Inc" at the end. */
function domainWords(name) {
  const words = name
    .toLowerCase()
    .normalize('NFKD')
    .replace(/\p{M}/gu, '')
    .split(/[\s-]+/)
    .map((word) => word.replace(/[^\p{L}\p{N}]/gu, ''))
    .filter(Boolean);
  while (words.length > 1 && LEGAL_FORM.test(words.at(-1))) words.pop();
  return words;
}

export default function GoogleDorkingModal({
  show,
  handleClose,
  onHide,
  companyName = '',
  onDomainAdd,
  error,
  onClearError,
}) {
  const closeFn = onHide || handleClose;
  const pasted = usePastedDomains(onDomainAdd);
  const [selectedPatternKey, setSelectedPatternKey] = useState(null);
  const [iframeError, setIframeError] = useState(false);
  const [patternFilter, setPatternFilter] = useState('');

  const dorkPatterns = useMemo(() => {
    const safeName = (companyName || '').trim();
    const words = domainWords(safeName);
    const joined = words.join('');
    const spellings = [...new Set([joined, words.join('-')])];
    // A domain is searched in both spellings, such as examplegroup.com and example-group.com.
    const either = (term) => spellings.map(term).join(' OR ');
    return [
      {
        category: 'Direct Domain Patterns',
        patterns: [
          { name: 'Primary .com', query: either((n) => `"${n}.com"`) },
          { name: 'Primary .net', query: either((n) => `"${n}.net"`) },
          { name: 'Primary .org', query: either((n) => `"${n}.org"`) },
          { name: 'Primary .app', query: either((n) => `"${n}.app"`) },
          { name: 'Primary .io', query: either((n) => `"${n}.io"`) },
          { name: 'Primary .co', query: either((n) => `"${n}.co"`) },
          { name: 'Primary .us', query: either((n) => `"${n}.us"`) },
          { name: 'Primary .biz', query: either((n) => `"${n}.biz"`) },
        ],
      },
      {
        category: 'Subdomain Discovery',
        patterns: [
          { name: 'All .com subdomains', query: either((n) => `site:*.${n}.com`) },
          { name: 'All .net subdomains', query: either((n) => `site:*.${n}.net`) },
          { name: 'All .org subdomains', query: either((n) => `site:*.${n}.org`) },
          { name: 'All .app subdomains', query: either((n) => `site:*.${n}.app`) },
          { name: 'All .io subdomains', query: either((n) => `site:*.${n}.io`) },
        ],
      },
      {
        category: 'Domain Variations',
        patterns: [
          { name: 'Company + domain', query: `"${safeName}" "domain" ".com"` },
          { name: 'Company + website', query: `"${safeName}" "website" ".com"` },
          { name: 'Company in URL', query: `"${safeName}" (${either((n) => `inurl:${n}`)})` },
          { name: 'Company plural', query: `"${joined}s.com"` },
          { name: "Company with 'the'", query: `"the${joined}.com"` },
          { name: "Company with 'my'", query: `"my${joined}.com"` },
          { name: "Company with 'get'", query: `"get${joined}.com"` },
          { name: "Company with 'go'", query: `"go${joined}.com"` },
        ],
      },
      {
        category: 'Official Website References',
        patterns: [
          { name: 'Visit our website', query: `"${safeName}" "visit our website"` },
          { name: 'Official website', query: `"${safeName}" "official website"` },
          { name: 'Company website', query: `"${safeName}" "company website"` },
          { name: 'Homepage references', query: `"${safeName}" "homepage"` },
          { name: 'WWW references', query: `"${safeName}" "www."` },
          { name: 'HTTPS references', query: `"${safeName}" "https://"` },
          { name: 'URL references', query: `"${safeName}" "url"` },
        ],
      },
      {
        category: 'Business & Marketing',
        patterns: [
          { name: 'Press releases', query: `"${safeName}" "press release" site:*.com` },
          { name: 'About us pages', query: `"${safeName}" inurl:about site:*.com` },
          { name: 'Contact pages', query: `"${safeName}" inurl:contact site:*.com` },
          { name: 'Careers pages', query: `"${safeName}" inurl:careers site:*.com` },
          { name: 'Investor relations', query: `"${safeName}" "investor relations"` },
          { name: 'News mentions', query: `"${safeName}" "news" site:*.com` },
        ],
      },
      {
        category: 'Technical Discovery',
        patterns: [
          { name: 'SSL certificates', query: `"${safeName}" site:crt.sh` },
          { name: 'DNS records', query: `"${safeName}" "DNS" "record"` },
          { name: 'Whois data', query: `"${safeName}" "whois" "domain"` },
          { name: 'Domain registration', query: `"${safeName}" "domain registration"` },
          { name: 'Certificate transparency', query: `"${safeName}" "certificate transparency"` },
        ],
      },
      {
        category: 'Brand Variations',
        patterns: [
          { name: 'No spaces', query: `"${joined}.com"` },
          { name: 'With dashes', query: `"${words.join('-')}.com"` },
          { name: 'With underscores', query: `inurl:${words.join('_')}` },
          { name: 'Abbreviated', query: `"${words.map((w) => w[0]).join('')}.com"` },
          { name: 'First word only', query: `"${words[0] || ''}.com"` },
          { name: 'Last word only', query: `"${words.at(-1) || ''}.com"` },
        ],
      },
      {
        category: 'International Domains',
        patterns: [
          { name: 'UK domains', query: `"${safeName}" site:*.co.uk` },
          { name: 'Canadian domains', query: `"${safeName}" site:*.ca` },
          { name: 'Australian domains', query: `"${safeName}" site:*.com.au` },
          { name: 'German domains', query: `"${safeName}" site:*.de` },
          { name: 'French domains', query: `"${safeName}" site:*.fr` },
          { name: 'European domains', query: `"${safeName}" site:*.eu` },
          { name: 'Japanese domains', query: `"${safeName}" site:*.jp` },
          { name: 'Brazilian domains', query: `"${safeName}" site:*.br` },
          { name: 'Spanish domains', query: `"${safeName}" site:*.es` },
          { name: 'Italian domains', query: `"${safeName}" site:*.it` },
          { name: 'Dutch domains', query: `"${safeName}" site:*.nl` },
          { name: 'Swiss domains', query: `"${safeName}" site:*.ch` },
          { name: 'Swedish domains', query: `"${safeName}" site:*.se` },
          { name: 'Indian domains', query: `"${safeName}" site:*.in` },
        ],
      },
      {
        category: 'Social & Email Discovery',
        patterns: [
          { name: 'Email domains', query: either((n) => `"@${n}.com"`) },
          { name: 'Contact emails', query: either((n) => `"contact@${n}"`) },
          { name: 'Info emails', query: either((n) => `"info@${n}"`) },
          { name: 'Support emails', query: either((n) => `"support@${n}"`) },
          { name: 'Social media links', query: `"${safeName}" "follow us" site:*.com` },
          { name: 'LinkedIn company', query: `"${safeName}" site:linkedin.com` },
        ],
      },
      {
        category: 'File & Document Discovery',
        patterns: [
          { name: 'PDF documents', query: `"${safeName}" filetype:pdf site:*.com` },
          { name: 'Word documents', query: `"${safeName}" filetype:doc site:*.com` },
          { name: 'Excel files', query: `"${safeName}" filetype:xls site:*.com` },
          { name: 'Privacy policies', query: `"${safeName}" "privacy policy" site:*.com` },
          { name: 'Terms of service', query: `"${safeName}" "terms of service" site:*.com` },
          { name: 'Annual reports', query: `"${safeName}" "annual report" filetype:pdf` },
        ],
      },
      {
        category: 'WHOIS & Registration Patterns',
        patterns: [
          { name: 'Registrant Organization', query: `"Registrant Organization" "${safeName}"` },
          { name: 'Registrant Name', query: `"Registrant Name" "${safeName}"` },
          { name: 'Registered to', query: `"Registered to" "${safeName}"` },
          { name: 'Domain Owner', query: `"Domain Owner" "${safeName}"` },
          { name: 'Domain registered by', query: `"Domain registered by" "${safeName}"` },
        ],
      },
      {
        category: 'Reverse WHOIS & Domain Databases',
        patterns: [
          { name: 'DomainTools WHOIS', query: `"${safeName}" site:whois.domaintools.com` },
          { name: 'WHOIS.com', query: `"${safeName}" site:whois.com` },
          { name: 'DomainBigData', query: `"${safeName}" site:domainbigdata.com` },
          { name: 'SecurityTrails', query: `"${safeName}" site:securitytrails.com` },
          { name: 'WhoXY', query: `"${safeName}" site:whoxy.com` },
        ],
      },
      {
        category: 'Modern TLDs & Extensions',
        patterns: [
          { name: 'AI domains', query: `"${safeName}" site:*.ai` },
          { name: 'XYZ domains', query: `"${safeName}" site:*.xyz` },
          { name: 'Tech domains', query: `"${safeName}" site:*.tech` },
          { name: 'Cloud domains', query: `"${safeName}" site:*.cloud` },
          { name: 'Inc domains', query: `"${safeName}" site:*.inc` },
          { name: 'Me domains', query: `"${safeName}" site:*.me` },
          { name: 'TV domains', query: `"${safeName}" site:*.tv` },
          { name: 'Info domains', query: `"${safeName}" site:*.info` },
          { name: 'Pro domains', query: `"${safeName}" site:*.pro` },
          { name: 'Site domains', query: `"${safeName}" site:*.site` },
          { name: 'Online domains', query: `"${safeName}" site:*.online` },
          { name: 'Store domains', query: `"${safeName}" site:*.store` },
          { name: 'Shop domains', query: `"${safeName}" site:*.shop` },
          { name: 'Dev domains', query: `"${safeName}" site:*.dev` },
        ],
      },
      {
        category: 'Domain Portfolio & Brand Protection',
        patterns: [
          { name: 'Domain portfolio', query: `"${safeName}" "domain portfolio"` },
          { name: 'Our domains', query: `"${safeName}" "our domains"` },
          { name: 'Brand protection', query: `"${safeName}" "brand protection"` },
          { name: 'List of domains', query: `"${safeName}" "list of domains"` },
          { name: 'All our domains', query: `"${safeName}" "all our domains"` },
          { name: 'Subsidiary domains', query: `"${safeName}" "subsidiary domains"` },
          { name: 'Acquired domains', query: `"${safeName}" "acquired domains"` },
        ],
      },
      {
        category: 'Public Filings & Legal',
        patterns: [
          { name: 'Intellectual property', query: `"${safeName}" "intellectual property"` },
          { name: 'Trademark domain', query: `"${safeName}" "trademark" "domain"` },
          { name: 'Legal domain', query: `"${safeName}" "legal" "domain"` },
          { name: 'Terms and conditions', query: `"${safeName}" "terms and conditions" "domain"` },
        ],
      },
      {
        category: 'DNS & Certificate Transparency',
        patterns: [
          { name: 'Google Transparency', query: `"${safeName}" site:transparencyreport.google.com` },
          { name: 'Censys', query: `"${safeName}" site:censys.io` },
          { name: 'Shodan', query: `"${safeName}" site:shodan.io` },
          { name: 'VirusTotal', query: `"${safeName}" site:virustotal.com` },
        ],
      },
      {
        category: 'Press Releases & News',
        patterns: [
          { name: 'Launches new domain', query: `"${safeName}" "launches new domain"` },
          { name: 'Announces new website', query: `"${safeName}" "announces new website"` },
          { name: 'Acquires domain', query: `"${safeName}" "acquires domain"` },
        ],
      },
      {
        category: 'Public Code & Configuration Leaks',
        patterns: [
          { name: 'GitHub README', query: `"${safeName}" site:github.com inurl:README` },
          { name: 'GitHub config', query: `"${safeName}" site:github.com inurl:config` },
          { name: 'Pastebin', query: `"${safeName}" site:pastebin.com` },
          { name: 'GitLab', query: `"${safeName}" site:gitlab.com` },
          { name: 'Bitbucket', query: `"${safeName}" site:bitbucket.org` },
          { name: 'ENV files', query: `"${safeName}" "domain" filetype:env` },
          { name: 'JSON files', query: `"${safeName}" "domain" filetype:json` },
          { name: 'YAML files', query: `"${safeName}" "domain" filetype:yaml` },
          { name: 'XML files', query: `"${safeName}" "domain" filetype:xml` },
        ],
      },
      {
        category: 'Analytics & Tracking',
        patterns: [
          { name: 'Google Analytics', query: `"${safeName}" "Google Analytics" "UA-" site:*.com` },
          { name: 'Google Tag Manager', query: `"${safeName}" "Google Tag Manager" "GTM-" site:*.com` },
          { name: 'Analytics.js', query: `"${safeName}" "analytics.js" site:*.com` },
          { name: 'Tracking ID', query: `"${safeName}" "tracking ID" site:*.com` },
        ],
      },
      {
        category: 'Archive & Historical Data',
        patterns: [
          { name: 'Web Archive', query: `"${safeName}" site:web.archive.org` },
          { name: 'Archive.org', query: `"${safeName}" site:archive.org` },
          { name: 'Archive.is', query: `"${safeName}" site:archive.is` },
          { name: 'Wayback Machine', query: `"${safeName}" site:waybackmachine.org` },
        ],
      },
      {
        category: 'Domain Sale & Auction Sites',
        patterns: [
          { name: 'Sedo', query: `"${safeName}" site:sedo.com` },
          { name: 'Afternic', query: `"${safeName}" site:afternic.com` },
          { name: 'Dan.com', query: `"${safeName}" site:dan.com` },
          { name: 'GoDaddy', query: `"${safeName}" site:godaddy.com` },
          { name: 'Namecheap', query: `"${safeName}" site:namecheap.com` },
          { name: 'Flippa', query: `"${safeName}" site:flippa.com` },
        ],
      },
      {
        category: 'Security & Threat Intelligence',
        patterns: [
          { name: 'VirusTotal', query: `"${safeName}" site:virustotal.com` },
          { name: 'AbuseIPDB', query: `"${safeName}" site:abuseipdb.com` },
          { name: 'ThreatCrowd', query: `"${safeName}" site:threatcrowd.org` },
          { name: 'Hybrid Analysis', query: `"${safeName}" site:hybrid-analysis.com` },
        ],
      },
      {
        category: 'App Stores & Mobile',
        patterns: [
          { name: 'Google Play Store', query: `"${safeName}" site:play.google.com` },
          { name: 'Apple App Store', query: `"${safeName}" site:apps.apple.com` },
          { name: 'App website', query: `"${safeName}" "app website"` },
          { name: 'Download our app', query: `"${safeName}" "download our app"` },
        ],
      },
      {
        category: 'CDN & Hosting',
        patterns: [
          { name: 'CDN references', query: `"${safeName}" "cdn" site:*.com` },
          { name: 'Hosted by', query: `"${safeName}" "hosted by" site:*.com` },
          { name: 'CloudFront', query: `"${safeName}" "cloudfront.net"` },
          { name: 'Azure Websites', query: `"${safeName}" "azurewebsites.net"` },
          { name: 'Heroku', query: `"${safeName}" "herokuapp.com"` },
        ],
      },
      {
        category: 'Advanced Discovery Patterns',
        patterns: [
          { name: 'Redirects to', query: `"${safeName}" "redirects to"` },
          { name: 'Formerly known as', query: `"${safeName}" "formerly known as"` },
          { name: 'Previously at', query: `"${safeName}" "previously at"` },
          { name: 'Parent company', query: `"${safeName}" "parent company"` },
          { name: 'Sister company', query: `"${safeName}" "sister company"` },
        ],
      },
    ];
  }, [companyName]);

  const groups = useMemo(() => {
    const q = patternFilter.trim().toLowerCase();
    return dorkPatterns
      .map((cat, ci) => {
        const items = cat.patterns
          .map((p, pi) => ({
            key: `${ci}:${pi}`,
            category: cat.category,
            ...p,
          }))
          .filter((item) => {
            if (!q) return true;
            return (
              item.name.toLowerCase().includes(q) ||
              item.query.toLowerCase().includes(q) ||
              item.category.toLowerCase().includes(q)
            );
          });
        return { key: String(ci), label: cat.category, items };
      })
      .filter((g) => g.items.length > 0);
  }, [dorkPatterns, patternFilter]);

  // Looked up in the full list, so filtering the patterns does not close the open one.
  const selectedPattern = useMemo(() => {
    if (!selectedPatternKey) return null;
    const [ci, pi] = selectedPatternKey.split(':').map(Number);
    return dorkPatterns[ci]?.patterns[pi] || null;
  }, [dorkPatterns, selectedPatternKey]);
  const currentSearchUrl = selectedPattern
    ? `https://www.google.com/search?q=${encodeURIComponent(selectedPattern.query)}&igu=1`
    : '';

  const loadSearchInIframe = (pattern) => {
    setSelectedPatternKey(pattern.key);
    setIframeError(false);
  };

  const openGoogleSearchInNewTab = (query) => {
    window.open(`https://www.google.com/search?q=${encodeURIComponent(query)}`, '_blank', 'noopener,noreferrer');
  };

  const handleDomainInputChange = (e) => {
    pasted.setText(e.target.value);
    if (error && onClearError) {
      onClearError();
    }
  };

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="full"
      surface="workspace"
      bodyFlush
      title="Google dorking"
      dirty={pasted.text.trim() !== ''}
      onDiscardFromGuard={() => pasted.setText('')}
      lead={companyName || 'Discover company root domains with search patterns'}
      headerActions={
        selectedPattern ? (
          <Button
            tier="primary"
            size="sm"
            icon="bi-box-arrow-up-right"
            onClick={() => openGoogleSearchInNewTab(selectedPattern.query)}
          >
            Open in Google
          </Button>
        ) : null
      }
    >
      <MasterDetail
        groups={groups}
        itemKey={(item) => item.key}
        selectedKey={selectedPatternKey}
        onSelect={(_, pattern) => loadSearchInIframe(pattern)}
        listHead={{ title: 'Dork patterns', emptyText: 'No patterns match this filter.' }}
        filter={{
          query: patternFilter,
          onQueryChange: setPatternFilter,
          placeholder: 'Filter patterns...',
        }}
        renderItem={(item) => (
          <div className="af-a5-stack" style={{ gap: '2px' }}>
            <div className="af-a5-split-head">
              <strong>{item.name}</strong>
              <span
                role="button"
                tabIndex={0}
                className="af-a5-hint"
                title="Open in google.com"
                onClick={(e) => {
                  e.stopPropagation();
                  openGoogleSearchInNewTab(item.query);
                }}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    e.stopPropagation();
                    openGoogleSearchInNewTab(item.query);
                  }
                }}
              >
                <i className="bi bi-box-arrow-up-right" aria-hidden="true" />
              </span>
            </div>
            <span className="af-a5-hint af-mono" style={{ fontSize: 'var(--font-size-12)' }}>
              {item.query}
            </span>
          </div>
        )}
        detail={
          <div className="af-a6-body">
            <div className="af-a6-scroll" style={{ flex: 1 }}>
              {selectedPattern && (
                <PanelHead
                  title={selectedPattern.name}
                  lead={selectedPattern.query}
                  actions={
                    <Button
                      tier="secondary"
                      size="sm"
                      icon="bi-box-arrow-up-right"
                      onClick={() => openGoogleSearchInNewTab(selectedPattern.query)}
                    >
                      Open in new tab (google.com)
                    </Button>
                  }
                />
              )}

              {iframeError && (
                <Callout tone="warning" compact>
                  Google blocked embedded search results. Use Open in new tab to inspect this query directly on google.com.
                </Callout>
              )}

              {currentSearchUrl ? (
                <iframe
                  src={currentSearchUrl}
                  style={{
                    width: '100%',
                    flex: '1 1 20rem',
                    minHeight: '20rem',
                    border: '1px solid var(--border-hairline)',
                    borderRadius: 'var(--radius-md)',
                    backgroundColor: 'var(--af-light-paper)',
                  }}
                  title="Google search results"
                  onError={() => setIframeError(true)}
                  onLoad={(e) => {
                    try {
                      const iframe = e.target;
                      if (!iframe.contentWindow || !iframe.contentWindow.location) {
                        setIframeError(true);
                      }
                    } catch {
                      setIframeError(true);
                    }
                  }}
                />
              ) : (
                <div className="af-a5-card">
                  <strong className="af-a5-card-title">Pick a pattern on the left</strong>
                  <p className="af-a5-hint mb-0">
                    Select any Google dork pattern to preview results or open it in google.com, then add discovered domains for {companyName || 'this company'} below.
                  </p>
                </div>
              )}

              <form className="af-a5-card" onSubmit={pasted.submit}>
                <strong className="af-a5-card-title">Add discovered domains</strong>
                {error && (
                  <Callout tone="danger" compact>
                    {error}
                  </Callout>
                )}
                <div className="af-a5-inline">
                  <Form.Control
                    type="text"
                    placeholder="example.com, example.net"
                    aria-label="Discovered domains"
                    value={pasted.text}
                    onChange={handleDomainInputChange}
                    style={{ maxWidth: '28rem' }}
                  />
                  <Button tier="primary" size="md" type="submit" busy={pasted.adding} busyLabel="Adding…" disabled={!pasted.text.trim()}>
                    Add domains
                  </Button>
                </div>
                <span className="af-a5-hint">
                  Paste one or more domains or web addresses. Domains saved here appear under Google dorking results and company root domains.
                </span>
              </form>
            </div>
          </div>
        }
      />
    </AppModal>
  );
}
