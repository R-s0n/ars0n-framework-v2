import { formatCount } from '../utils/formatters';

export const SCORE_PARTS = [
  { key: 'names', label: 'Names known below it', max: 30 },
  { key: 'test_names', label: 'Names like dev, vpn, admin', max: 20 },
  { key: 'forgotten', label: 'Looks forgotten', max: 25 },
  { key: 'easy_to_miss', label: 'Easy to miss', max: 15 },
  { key: 'try_now', label: 'Something to try right away', max: 10 },
];

export const SHODAN_SEARCH_ORDER = ['certificate', 'network', 'title', 'words', 'provider'];

export const SHODAN_SEARCH_CARDS = [
  {
    how: 'certificate',
    name: 'Certificate owner',
    strong: true,
    what: 'The certificate was issued to the company. A strong sign.',
  },
  {
    how: 'network',
    name: 'Network owner',
    strong: true,
    what: "The server is in the company's own network. A strong sign.",
  },
  {
    how: 'title',
    name: 'Page title',
    strong: false,
    what: "The company's name is in the title. Weak: many shops have similar names.",
  },
  {
    how: 'words',
    name: 'Words on the page',
    strong: false,
    what: 'The name is somewhere on the page. Says nothing about the owner.',
  },
];

const SOURCE_LABELS = {
  ctl_company: 'CTL',
  google_dorking: 'Google dorking',
  reverse_whois: 'Reverse Whois',
  securitytrails_company: 'SecurityTrails',
  github_recon: 'GitHub Recon',
  shodan_company: 'Shodan',
  censys_company: 'Censys',
  amass_intel: 'Amass Intel',
};

export function possessiveCompany(companyName) {
  const clean = String(companyName || '').trim();
  if (!clean) return "The company's";
  return /s$/i.test(clean) ? `${clean}'` : `${clean}'s`;
}

export function whoseLabel(whose) {
  switch (whose) {
    case 'proven':
      return 'Proven';
    case 'likely':
      return 'Likely';
    case 'maybe':
      return 'Maybe';
    case 'was_theirs':
      return 'Was theirs';
    case 'none':
      return 'No link found';
    case 'other':
      return "Someone else's";
    case 'unchecked':
    default:
      return 'Unchecked';
  }
}

export function whoseTone(whose) {
  if (whose === 'proven' || whose === 'likely') return 'theirs';
  if (whose === 'maybe' || whose === 'was_theirs') return 'maybe';
  if (whose === 'none' || whose === 'other') return 'caution';
  return 'muted';
}

export function tabKeyForWhose(whose) {
  if (whose === 'proven' || whose === 'likely') return 'theirs';
  if (whose === 'maybe' || whose === 'was_theirs') return 'maybe';
  if (whose === 'none') return 'none';
  if (whose === 'other') return 'other';
  return 'unchecked';
}

export function pointTierOf(points) {
  const n = Number(points) || 0;
  if (n >= 40) return 'start';
  if (n >= 20) return 'worth';
  return 'little';
}

export function needsConfirmToAdd(whose) {
  return whose === 'none' || whose === 'other';
}

export function tabDefinitions(companyName, counts = {}) {
  return [
    { id: 'theirs', name: possessiveCompany(companyName), count: Number(counts.theirs) || 0 },
    { id: 'maybe', name: 'Maybe', count: Number(counts.maybe) || 0 },
    { id: 'none', name: 'No link found', count: Number(counts.none) || 0 },
    { id: 'other', name: "Someone else's", count: Number(counts.other) || 0 },
    { id: 'all', name: 'All', count: Number(counts.all) || 0 },
  ];
}

export function tabHint(tabId, companyName) {
  const comp = String(companyName || '').trim() || 'the company';
  switch (tabId) {
    case 'theirs':
      return 'The domain itself matters less than what is below it. Many good ones have no front page.';
    case 'maybe':
      return 'Open one to see what speaks for it. If you know it is theirs, add it.';
    case 'none':
      return 'Mostly pages that mention the company, found by Shodan.';
    case 'other':
      return `Other companies with a similar name, and domains ${comp} gave up.`;
    case 'all':
    default:
      return 'Everything the scan looked at. Nothing is left out.';
  }
}

export function groupHeading(groupId, count, companyName) {
  const comp = String(companyName || '').trim() || 'the company';
  const noun = count === 1 ? 'domain' : 'domains';
  switch (groupId) {
    case 'start':
      return { name: 'Start here', sub: `${formatCount(count)} ${noun}, 40 points or more`, accent: true };
    case 'worth':
      return { name: 'Worth a look', sub: `${formatCount(count)} ${noun}, 20 to 39 points`, accent: false };
    case 'little':
      return { name: 'Little to see', sub: `${formatCount(count)} ${noun}, under 20 points`, accent: false };
    case 'maybe':
      return { name: 'Maybe', sub: `Something points to ${comp}, but there is no proof`, accent: false };
    case 'none':
      return { name: 'No link found', sub: `Nothing connects these to ${comp}`, accent: false };
    case 'other':
      return { name: "Someone else's", sub: 'The records name another owner', accent: false };
    case 'unchecked':
    default:
      return { name: 'Not checked yet', sub: 'Run Investigate to check these domains', accent: false };
  }
}

export function signIconLabel(says) {
  if (says === 'yes') return 'Speaks for it';
  if (says === 'no') return 'Speaks against it';
  return 'Says nothing';
}

function withPeriod(text) {
  const s = String(text || '').trim();
  if (!s) return '';
  return /[.!?]$/.test(s) ? s : `${s}.`;
}

export function signSentence(sign, companyName) {
  if (!sign || !sign.code) return '';
  const val = String(sign.value || '').trim();
  const poss = possessiveCompany(companyName);
  const comp = String(companyName || '').trim() || 'the company';

  switch (sign.code) {
    case 'registered':
      return val ? withPeriod(`Registered to ${val}`) : 'Registered to a known company owner.';
    case 'confirmed':
      return 'This is the domain you confirmed.';
    case 'own_network':
      return val
        ? `Its address is in ${val}, ${poss} own network.`
        : `Its address is on ${poss} own network.`;
    case 'registered_other':
      return val ? withPeriod(`Registered to ${val}`) : 'Registered to another company.';
    case 'site_certificate':
      return val ? withPeriod(`Site certificate issued to ${val}`) : 'Site certificate names a known company owner.';
    case 'certificate':
      return val ? withPeriod(`Certificates issued to ${val}`) : 'Certificates issued to a known company owner.';
    case 'had_certificate':
      return val ? withPeriod(`Certificates were issued to ${val}`) : 'Certificates were once issued to the company.';
    case 'not_registered':
      return 'Nobody owns this domain today. Anyone could register it.';
    case 'registered_again':
      return val
        ? `Registered again in ${val}, after ${poss} last certificate.`
        : `Registered again after ${poss} last certificate.`;
    case 'certificate_no_date':
      return val
        ? `Certificates issued to ${val}, but the registration date is unknown.`
        : 'Certificates issued to a known name, but the registration date is unknown.';
    case 'old_certificate':
      return val
        ? `Certificates issued to ${val}. That is too old to prove who has it today.`
        : 'Certificates issued to a known name, but too old to prove who has it today.';
    case 'redirects_to':
      return val ? withPeriod(`Redirects to ${val}`) : 'Redirects to a proven domain.';
    case 'same_ns':
      return val ? withPeriod(`Uses the same name servers as ${val}`) : 'Uses the same name servers as a proven domain.';
    case 'same_ip':
      return val ? withPeriod(`Uses the same IP address as ${val}`) : 'Uses the same IP address as a proven domain.';
    case 'same_registrar':
      return val
        ? withPeriod(`Registered through the same corporate registrar as ${val}`)
        : 'Registered through the same corporate registrar as a proven domain.';
    case 'goes_elsewhere':
      return val
        ? `Sends its visitors to ${val}, which is not proven to be ${poss}.`
        : 'Sends its visitors to a domain that is not proven.';
    case 'similar_owner':
      return val
        ? `Registered to ${val}, a similar name. Run CTL to find out if it belongs to ${comp}.`
        : `Registered to a similar name. Run CTL to find out if it belongs to ${comp}.`;
    case 'same_tracking':
      return val ? withPeriod(`Shares a tracking ID with ${val}`) : 'Shares a tracking ID with a proven domain.';
    case 'same_icon':
      return val ? withPeriod(`Uses the same site icon as ${val}`) : 'Uses the same site icon as a proven domain.';
    case 'similar_certificate':
      return val ? withPeriod(`Certificate issued to a similar name: ${val}`) : 'Certificate issued to a similar company name.';
    case 'only_page_words':
      return `Only the word "${val || comp}" on the page. Any page can have that.`;
    case 'owner_hidden':
      return 'The owner is hidden in the registration record.';
    case 'no_record':
      return 'No public registration record was available for this domain.';
    case 'no_owner_in_record':
      return 'The owner is not listed in the registration record.';
    case 'owner_unread':
      return 'The registrar did not answer, so the owner is not known yet.';
    default:
      return val ? `${sign.code}: ${val}` : sign.code;
  }
}

export function primaryProofLine(row, companyName) {
  if (!row) return '';
  if (row.whose === 'unchecked') return 'Not checked yet';

  const signs = Array.isArray(row.signs) ? row.signs : [];
  const poss = possessiveCompany(companyName);

  if (row.whose === 'was_theirs') {
    return 'Not registered any more';
  }

  const first = signs[0];
  if (first) {
    const val = String(first.value || '').trim();
    switch (first.code) {
      case 'registered':
        return val ? `Registered to ${val}` : 'Registered to known owner';
      case 'confirmed':
        return 'The domain you confirmed';
      case 'own_network':
        return `On ${poss} own network`;
      case 'registered_other':
        return val ? `Registered to ${val}` : 'Registered to another owner';
      case 'site_certificate':
        return val ? `Site certificate issued to ${val}` : 'Site certificate names the company';
      case 'certificate':
        return val ? `Certificates issued to ${val}` : 'Certificates issued to the company';
      case 'not_registered':
        return 'Not registered any more';
      case 'registered_again':
        return val ? `Registered again in ${val} by someone else` : 'Registered again by someone else';
      case 'certificate_no_date':
        return val ? `Certificates issued to ${val}` : 'Certificates issued to the company';
      case 'old_certificate':
        return val ? `Old certificates issued to ${val}` : 'Old certificates issued to the company';
      case 'similar_owner':
        return val ? `Registered to ${val}, a similar name` : 'Registered to a similar name';
      case 'redirects_to':
        return val ? `Redirects to ${val}` : 'Redirects to a proven domain';
      case 'same_ns':
        return val ? `Same name servers as ${val}` : 'Same name servers as a proven domain';
      case 'same_ip':
        return val ? `Same address as ${val}` : 'Same address as a proven domain';
      case 'same_tracking':
        return val ? `Same tracking ID as ${val}` : 'Same tracking ID as a proven domain';
      case 'same_icon':
        return val ? `Same site icon as ${val}` : 'Same site icon as a proven domain';
      case 'similar_certificate':
        return val ? `Certificate issued to ${val}` : 'Certificate issued to a similar name';
      case 'only_page_words':
        return 'Found through the words on its page';
      case 'owner_hidden':
        return 'Owner hidden in registration record';
      case 'no_record':
        return 'No registration record available';
      case 'no_owner_in_record':
        return 'No owner in registration record';
      case 'owner_unread':
        return 'Registrar did not answer';
      default:
        return signSentence(first, companyName);
    }
  }

  if (Array.isArray(row.shodan) && row.shodan.length > 0) {
    return `Found via Shodan: ${shodanHowLabel(row.shodan[0].how).toLowerCase()}`;
  }
  return 'No registration link found';
}

export function frontPageText(front) {
  if (!front || (!front.answer && !front.status && !front.goes_to)) return '-';
  if (front.goes_to) {
    return front.status ? `${front.status} to ${front.goes_to}` : `Redirects to ${front.goes_to}`;
  }
  switch (front.answer) {
    case 'ok': {
      const title = String(front.title || '').trim();
      if (front.status && title) return `${front.status}, "${title}"`;
      if (front.status && front.empty) return `${front.status}, empty page`;
      if (front.status) return `HTTP ${front.status}`;
      return title ? `"${title}"` : 'Answered';
    }
    case 'no_address':
      return 'No address on the bare name';
    case 'no_answer':
      return 'No answer within 10 seconds';
    case 'refused':
      return 'Connection refused';
    case 'cut_off':
      return 'No answer: the site cuts our connection';
    case 'left_out':
      return 'Left out by scope rules';
    case 'failed':
      return 'Could not connect';
    default:
      if (front.status && front.title) return `${front.status}, "${front.title}"`;
      if (front.status) return `HTTP ${front.status}`;
      return '-';
  }
}

export function forgottenPhrase(parts, front) {
  const f = Number(parts?.forgotten) || 0;
  if (f >= 25) return 'Self-signed certificate';
  if (f >= 20) return 'Expired certificate';
  if (f >= 15) return 'Certificate belongs to another name';
  if (f >= 10) {
    const yr = Number(front?.copyright_year) || 0;
    return yr > 0 ? `Copyright from ${yr}` : 'Old copyright year';
  }
  return '';
}

export function whyWorthYourTime(row, companyName) {
  if (!row) return '';
  const comp = String(companyName || '').trim() || 'the company';
  const poss = possessiveCompany(companyName);
  const namesBelow = Number(row.names_below) || 0;
  const testNames = Number(row.test_names) || 0;
  const signs = Array.isArray(row.signs) ? row.signs : [];
  const shodan = Array.isArray(row.shodan) ? row.shodan : [];
  const namesNoun = namesBelow === 1 ? 'name' : 'names';

  if (row.whose === 'unchecked') {
    if (namesBelow > 0 && testNames > 0) {
      return `${formatCount(namesBelow)} ${namesNoun} below it, ${formatCount(testNames)} look like test or admin`;
    }
    if (namesBelow > 0) {
      return `${formatCount(namesBelow)} ${namesNoun} below it`;
    }
    return 'Run Investigate to check ownership and front page';
  }

  if (row.whose === 'other') {
    if (signs.some((s) => s.code === 'registered_again')) {
      return `Was ${poss} once, registered again by someone else`;
    }
    if (shodan.some((s) => s.how === 'provider')) {
      return 'The provider of a server that Shodan found';
    }
    return 'Registered to another company';
  }

  if (row.whose === 'was_theirs') {
    if (namesBelow > 0) {
      return `${formatCount(namesBelow)} ${namesNoun} below it once had certificates`;
    }
    return 'Once had certificates for this company, no longer registered';
  }

  if (row.whose === 'none' && signs.some((s) => s.code === 'only_page_words')) {
    return `The page says "${comp}", nothing else`;
  }

  if (row.front?.sign_in && namesBelow > 0) {
    return `A sign-in page, and ${formatCount(namesBelow)} ${namesNoun} below it`;
  }
  if (row.front?.sign_in) {
    return 'A sign-in page on the front page';
  }

  const forgot = forgottenPhrase(row.parts, row.front);
  if (forgot) {
    if (signs.some((s) => s.code === 'own_network')) {
      return `${forgot}, on ${poss} own network`;
    }
    if (namesBelow > 0) {
      return `${forgot}, and ${formatCount(namesBelow)} ${namesNoun} below it`;
    }
    return forgot;
  }

  if (namesBelow > 0 && testNames > 0) {
    return `${formatCount(namesBelow)} ${namesNoun} below it, ${formatCount(testNames)} look like test or admin`;
  }

  if (namesBelow > 0 && Number(row.parts?.easy_to_miss) > 0) {
    return `${formatCount(namesBelow)} ${namesNoun} below it, and nothing in the name says ${comp}`;
  }

  if (namesBelow > 0) {
    return `${formatCount(namesBelow)} ${namesNoun} below it`;
  }

  const samePage = Number(row.same_page_as) || 0;
  if (samePage > 0 && row.front?.empty) {
    return `Same empty page as ${formatCount(samePage)} other ${samePage === 1 ? 'domain' : 'domains'}`;
  }
  if (samePage > 0) {
    return `Same front page as ${formatCount(samePage)} other ${samePage === 1 ? 'domain' : 'domains'}`;
  }

  if (Number(row.parts?.easy_to_miss) > 0 && row.front?.title) {
    return `Live page, and nothing in the name says ${comp}`;
  }

  if (shodan.length > 0) {
    return `Found by Shodan (${shodanHowLabel(shodan[0].how).toLowerCase()})`;
  }

  if (row.front?.answer === 'ok') {
    return 'Live front page';
  }

  return 'No other names known below it yet';
}

export function confirmHeading(whose, companyName) {
  if (whose === 'other') {
    return 'This domain belongs to someone else.';
  }
  return `Nothing shows that this domain is ${possessiveCompany(companyName)}.`;
}

export function answerBuckets(answers = {}) {
  const safe = answers && typeof answers === 'object' ? answers : {};
  const base = [
    { key: 'ok', name: 'Answers', count: Number(safe.ok) || 0, accent: true },
    { key: 'no_address', name: 'Has no address', count: Number(safe.no_address) || 0, accent: false },
    { key: 'no_answer', name: "Doesn't answer", count: Number(safe.no_answer) || 0, accent: false },
    { key: 'cut_off', name: 'Cuts our connection', count: Number(safe.cut_off) || 0, accent: false },
  ];
  const extras = [
    { key: 'refused', name: 'Connection refused', count: Number(safe.refused) || 0, accent: false },
    { key: 'left_out', name: 'Left out by scope', count: Number(safe.left_out) || 0, accent: false },
    { key: 'failed', name: 'Could not connect', count: Number(safe.failed) || 0, accent: false },
  ].filter((item) => item.count > 0);

  const list = [...base, ...extras];
  const max = Math.max(1, ...list.map((item) => item.count));
  return list.map((item) => ({
    ...item,
    widthPct: item.count > 0 ? Math.max(3, Math.round((item.count / max) * 100)) : 0,
  }));
}

export function shodanHowLabel(how) {
  switch (how) {
    case 'certificate':
      return 'Certificate owner';
    case 'network':
      return 'Network owner';
    case 'title':
      return 'Page title';
    case 'words':
      return 'Words on the page';
    case 'provider':
      return 'Provider of the server';
    default:
      return how ? String(how) : '-';
  }
}

export function isStrongShodanReason(how) {
  return how === 'certificate' || how === 'network';
}

export function shodanReasonRank(how) {
  const idx = SHODAN_SEARCH_ORDER.indexOf(how);
  return idx >= 0 ? idx : SHODAN_SEARCH_ORDER.length;
}

export function shodanMatchedText(how, matched) {
  const text = String(matched || '').trim();
  if (!text) return '-';
  switch (how) {
    case 'certificate':
      return `Issued to ${text}`;
    case 'network':
      return `Server in ${text}`;
    case 'title':
    case 'words':
      return `"${text}"`;
    case 'provider':
      return `The server's own name is ${text}`;
    default:
      return text;
  }
}

export function sourceDisplayName(src) {
  return SOURCE_LABELS[src] || src;
}

export function splitProgressItem(itemText) {
  const raw = String(itemText || '').trim();
  if (!raw) return { hosts: '', tail: '' };
  const match = raw.match(/^(.*?)(\s+and\s+\d+\s+more)$/i);
  if (match) {
    return { hosts: match[1].trim(), tail: match[2] };
  }
  return { hosts: raw, tail: '' };
}
