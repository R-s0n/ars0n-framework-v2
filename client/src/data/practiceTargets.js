// Public sites whose owners invite anyone to scan them. Add a site only when its own page says so, and
// keep server/docs/start/practice-targets.md in step: it quotes each owner's words.

export const PRACTICE_TARGETS = Object.freeze([
  {
    id: 'gin-and-juice',
    name: 'Gin & Juice Shop',
    owner: 'PortSwigger',
    type: 'URL',
    target: 'https://ginandjuice.shop',
    learn: 'A modern shop with XSS, SQL injection, XXE and a login. Start here.',
    rule: 'Built by PortSwigger for testing web vulnerability scanners.',
  },
  {
    id: 'dvwa',
    name: 'Damn Vulnerable Web Application',
    owner: 'Pentest-Tools.com',
    type: 'URL',
    target: 'https://pentest-ground.com:4280',
    learn: 'Classic web app with SQL injection, XSS and CSRF.',
    rule: 'Other people scan it at the same time. It resets every 30 minutes.',
  },
  {
    id: 'guardianleaks',
    name: 'GuardianLeaks',
    owner: 'Pentest-Tools.com',
    type: 'URL',
    target: 'https://pentest-ground.com:81',
    learn: 'Web app with SSRF, XSS and code injection.',
    rule: 'Other people scan it at the same time. It resets every 30 minutes.',
  },
  {
    id: 'dvga',
    name: 'Damn Vulnerable GraphQL Application',
    owner: 'Pentest-Tools.com',
    type: 'URL',
    target: 'https://pentest-ground.com:5013',
    learn: 'GraphQL API with command injection, SQL injection and XSS.',
    rule: 'Other people scan it at the same time. It resets every 30 minutes.',
  },
  {
    id: 'restflaw',
    name: 'RestFlaw',
    owner: 'Pentest-Tools.com',
    type: 'URL',
    target: 'https://pentest-ground.com:9000',
    learn: 'REST API with SQL injection, code injection and XXE.',
    rule: 'Other people scan it at the same time. It resets every 30 minutes.',
  },
  {
    id: 'firing-range',
    name: 'Firing Range',
    owner: 'Google',
    type: 'URL',
    target: 'https://public-firing-range.appspot.com',
    learn: 'Many small XSS, CORS and clickjacking cases for crawlers and XSS tools.',
    rule: 'Built by Google as a test bed for web security scanners.',
  },
]);

export const PRACTICE_TARGETS_DOC = '#/docs/start/practice-targets';
