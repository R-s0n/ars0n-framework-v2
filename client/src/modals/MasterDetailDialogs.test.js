import React from 'react';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import { ApplicationQuestionsModal } from './ApplicationQuestionsModal';
import GoogleDorkingModal from './GoogleDorkingModal';
import { MechanismsModal } from './MechanismsModal';
import { NotableObjectsModal } from './NotableObjectsModal';
import PossibleAttacksModal from './PossibleAttacksModal';
import RecordAuthFlowsModal from './RecordAuthFlowsModal';
import { SecurityControlsModal } from './SecurityControlsModal';
import { ThreatModelModal } from './ThreatModelModal';

const TARGET = { id: 't1', scope_target: 'https://app.test' };

const threat = (id, mechanism, extra = {}) => ({
  id,
  category: 'spoofing',
  mechanism,
  target_object: 'Session',
  url: `https://app.test/${id}`,
  steps: '["Step one"]',
  security_controls: '[]',
  attack_custom_name: `Attack on ${mechanism}`,
  severity: 'moderate',
  ...extra,
});

const RESPONSES = {
  '/api/threat-model/t1': [threat('th1', 'Login'), threat('th2', 'Password reset')],
  '/api/auth-flows/t1': [
    { id: 'f1', name: 'First login', category: 'login', step_count: 1 },
    { id: 'f2', name: 'Second login', category: 'login', step_count: 1 },
  ],
  '/api/auth-recording/target/t1': [],
  '/api/auth-recording/active/t1': { recording: null },
  '/api/auth-flows/flow/f2/steps': [{ id: 's1', step_order: 1, raw_request: 'POST /login HTTP/1.1\r\nHost: app.test' }],
};

const writes = () => global.fetch.mock.calls
  .filter(([, init]) => init?.method)
  .map(([url, init]) => [init.method, url, init.body ? JSON.parse(init.body) : null]);

beforeEach(() => {
  let nextId = 100;
  global.fetch = vi.fn(async (input, init) => {
    let body = RESPONSES[String(input)] ?? [];
    if (init?.method) {
      nextId += 1;
      body = { id: `n${nextId}`, ...(init.body ? JSON.parse(init.body) : {}) };
    }
    return { ok: true, status: 200, json: async () => body, text: async () => '' };
  });
});

const props = { show: true, handleClose: () => {}, activeTarget: TARGET };

const DIALOGS = [
  ['Threat model', <ThreatModelModal {...props} />, 'New threat'],
  ['Application questions', <ApplicationQuestionsModal {...props} />],
  ['Mechanisms', <MechanismsModal {...props} />, 'New mechanism'],
  ['Notable objects', <NotableObjectsModal {...props} />, 'New object type'],
  ['Security controls', <SecurityControlsModal {...props} />, 'New control'],
  ['Possible attacks', <PossibleAttacksModal show handleClose={() => {}} category="spoofing" />],
  ['Record auth flows', <RecordAuthFlowsModal show handleClose={() => {}} scopeTargetId="t1" scopeTargetUrl="https://app.test" />],
  ['Google dorking', <GoogleDorkingModal show handleClose={() => {}} companyName="Acme" />],
];

const entries = () => [...document.querySelectorAll('.af-md-item')];
const entry = (text) => entries().find((el) => el.textContent.startsWith(text));
const detail = () => within(document.querySelector('.af-md-detail-pane'));
const loaded = () => waitFor(() => {
  expect(entries().length).toBeGreaterThan(1);
  expect(detail().queryByRole('status', { name: '' })?.textContent || '').not.toMatch(/^Loading/);
});

// What each dialog shows as the title of the second entry.
const secondTitle = () => {
  const el = entries()[1];
  return (el.querySelector('strong') || el.querySelector('span') || el).textContent;
};

test.each(DIALOGS)('%s opens the entry that is clicked', async (name, dialog) => {
  render(dialog);
  await loaded();
  // The heading of a threat is its attack, not its mechanism.
  const title = name === 'Threat model' ? 'Attack on Password reset' : secondTitle();
  fireEvent.click(entries()[1]);

  await waitFor(() => expect(detail().getByRole('heading', { name: title })).toBeInTheDocument());
  expect(entries()[1]).toHaveAttribute('aria-current', 'true');
});

test.each(DIALOGS)('%s filters its list', async (_name, dialog) => {
  render(dialog);
  await loaded();
  const box = document.querySelector('.af-md-list-filter input');
  fireEvent.change(box, { target: { value: 'no such entry' } });
  expect(entries()).toHaveLength(0);
  fireEvent.change(box, { target: { value: '' } });
  expect(entries().length).toBeGreaterThan(1);
});

test.each(DIALOGS.filter(([, , label]) => label))('%s has its New button', async (_name, dialog, label) => {
  render(dialog);
  await loaded();
  fireEvent.click(screen.getByRole('button', { name: label }));
  if (label === 'New threat') {
    expect(detail().getByRole('heading', { name: 'New threat' })).toBeInTheDocument();
    return;
  }
  const input = await waitFor(() => document.querySelector('[id^="af-new-"]') || Promise.reject(new Error('no input')));
  fireEvent.change(input, { target: { value: 'My own entry' } });
  fireEvent.keyDown(input, { key: 'Enter' });
  await waitFor(() => expect(detail().getByRole('heading', { name: 'My own entry' })).toBeInTheDocument());
});

test('the dorking preview loads the query of the clicked pattern and stays open while filtering', async () => {
  render(<GoogleDorkingModal show handleClose={() => {}} companyName="Acme" />);
  fireEvent.click(entries()[1]);
  const src = () => screen.getByTitle('Google search results').getAttribute('src');
  expect(src()).toContain(encodeURIComponent('"acme.net"'));
  fireEvent.change(document.querySelector('.af-md-list-filter input'), { target: { value: 'linkedin' } });
  expect(detail().getByRole('heading', { name: 'Primary .net' })).toBeInTheDocument();
  expect(src()).toContain(encodeURIComponent('"acme.net"'));
});

test('dorking patterns for a domain work for a name with spaces and signs', () => {
  render(<GoogleDorkingModal show handleClose={() => {}} companyName="Société Northwind & Co., Ltd." />);
  const query = (name) => entries().find((el) => el.querySelector('strong').textContent === name)
    .querySelector('.af-mono').textContent;
  expect(query('Primary .com')).toBe('"societenorthwind.com" OR "societe-northwind.com"');
  expect(query('All .io subdomains')).toBe('site:*.societenorthwind.io OR site:*.societe-northwind.io');
  expect(query('Company in URL')).toBe('"Société Northwind & Co., Ltd." (inurl:societenorthwind OR inurl:societe-northwind)');
  expect(query("Company with 'the'")).toBe('"thesocietenorthwind.com"');
  expect(query('Abbreviated')).toBe('"sn.com"');
  expect(query('Press releases')).toBe('"Société Northwind & Co., Ltd." "press release" site:*.com');
  // A site: or inurl: term ends at the first space.
  for (const el of entries()) {
    const text = el.querySelector('.af-mono').textContent;
    expect(text).not.toMatch(/(site|inurl):[^ ]*Société/);
    expect(text).not.toMatch(/Ltd\.\.(com|net|org|io)/);
  }
});

test('a typed answer is not carried over to the next question', async () => {
  render(<ApplicationQuestionsModal {...props} />);
  await loaded();
  const [first, second, third] = entries().map((el) => el.querySelector('span').textContent);
  fireEvent.click(entry(first));
  const box = () => screen.getByPlaceholderText('Enter your answer here...');
  fireEvent.change(box(), { target: { value: 'Go and Postgres' } });

  fireEvent.click(entry(second));
  expect(detail().getByRole('heading', { name: first })).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Save and switch' }));
  await waitFor(() => expect(detail().getByRole('heading', { name: second })).toBeInTheDocument());
  expect(writes()).toEqual([
    ['POST', '/api/application-questions/t1/answers', { question: first, answer: 'Go and Postgres' }],
  ]);
  expect(box()).toHaveValue('');

  fireEvent.change(box(), { target: { value: 'Draft' } });
  fireEvent.click(entry(third));
  fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
  await waitFor(() => expect(detail().getByRole('heading', { name: third })).toBeInTheDocument());
  expect(box()).toHaveValue('');
  expect(writes()).toHaveLength(1);
});

test('a new example and an edited one are both saved before switching', async () => {
  render(<MechanismsModal {...props} />);
  await loaded();
  const [first, second] = entries().map((el) => el.querySelector('span').textContent);
  fireEvent.click(entry(first));
  fireEvent.change(screen.getByPlaceholderText('https://example.com/mechanism'), { target: { value: 'https://app.test/a' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save example' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
  const [edited, added] = screen.getAllByPlaceholderText('https://example.com/mechanism');
  fireEvent.change(edited, { target: { value: 'https://app.test/b' } });
  fireEvent.change(added, { target: { value: 'https://app.test/c' } });

  fireEvent.click(entry(second));
  fireEvent.click(screen.getByRole('button', { name: 'Save and switch' }));
  await waitFor(() => expect(detail().getByRole('heading', { name: second })).toBeInTheDocument());
  expect(writes().slice(1).map(([method, , body]) => [method, body.url])).toEqual([
    ['POST', 'https://app.test/c'],
    ['PUT', 'https://app.test/b'],
  ]);
});

test('switching objects closes the editor, so the JSON cannot be saved to another object', async () => {
  render(<NotableObjectsModal {...props} />);
  await loaded();
  fireEvent.click(entries()[0]);
  fireEvent.click(screen.getByRole('button', { name: 'Add object structure' }));
  fireEvent.change(screen.getByLabelText('JSON object structure'), { target: { value: '{"id": ' } });

  fireEvent.click(entries()[1]);
  fireEvent.click(screen.getByRole('button', { name: 'Save and switch' }));
  expect(await screen.findByText(/Invalid JSON format/)).toBeInTheDocument();
  expect(entries()[0]).toHaveAttribute('aria-current', 'true');

  fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
  await waitFor(() => expect(entries()[1]).toHaveAttribute('aria-current', 'true'));
  expect(screen.queryByLabelText('JSON object structure')).not.toBeInTheDocument();
  expect(screen.queryByText(/Invalid JSON format/)).not.toBeInTheDocument();
  expect(writes()).toEqual([]);
});

test('threats: edits are guarded, a delete confirm belongs to one threat, and the severity word is shown', async () => {
  render(<ThreatModelModal {...props} />);
  await loaded();
  fireEvent.click(entry('Login'));
  await waitFor(() => expect(detail().getByText('Medium')).toBeInTheDocument());

  fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
  expect(screen.getByText('Delete this threat?')).toBeInTheDocument();
  fireEvent.click(entry('Password reset'));
  await waitFor(() => expect(detail().getByRole('heading', { name: 'Attack on Password reset' })).toBeInTheDocument());
  expect(screen.queryByText('Delete this threat?')).not.toBeInTheDocument();

  fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
  fireEvent.click(entry('Login'));
  await waitFor(() => expect(detail().getByRole('heading', { name: 'Attack on Login' })).toBeInTheDocument());

  fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
  fireEvent.change(screen.getByPlaceholderText('An attacker can ...'), { target: { value: 'Changed' } });
  fireEvent.click(entry('Password reset'));
  fireEvent.click(screen.getByRole('button', { name: 'Save and switch' }));
  await waitFor(() => expect(detail().getByRole('heading', { name: 'Attack on Password reset' })).toBeInTheDocument());
  expect(writes()).toEqual([
    ['PUT', '/api/threat-model/th1', expect.objectContaining({ one_sentence: 'Changed', severity: 'moderate' })],
  ]);
});

test('changing the tab asks about edits to a threat, and saves them to that threat', async () => {
  render(<ThreatModelModal {...props} />);
  await loaded();
  const tab = (name) => screen.getByRole('tab', { name });
  const edit = async (value) => {
    fireEvent.click(entry('Login'));
    await waitFor(() => expect(detail().getByRole('heading', { name: 'Attack on Login' })).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    fireEvent.change(screen.getByPlaceholderText('An attacker can ...'), { target: { value } });
    fireEvent.click(tab(/ampering/));
    expect(tab(/poofing/)).toHaveAttribute('aria-selected', 'true');
  };

  await edit('Dropped');
  fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
  await waitFor(() => expect(tab(/ampering/)).toHaveAttribute('aria-selected', 'true'));
  expect(screen.queryByRole('button', { name: 'Save threat' })).not.toBeInTheDocument();
  expect(writes()).toEqual([]);

  fireEvent.click(tab(/poofing/));
  await edit('Kept');
  fireEvent.click(screen.getByRole('button', { name: 'Save and switch' }));
  await waitFor(() => expect(tab(/ampering/)).toHaveAttribute('aria-selected', 'true'));
  expect(writes()).toEqual([
    ['PUT', '/api/threat-model/th1', expect.objectContaining({ one_sentence: 'Kept', category: 'spoofing' })],
  ]);
});

test('a new threat moves to the tab that is opened, with its text', async () => {
  render(<ThreatModelModal {...props} />);
  await loaded();
  fireEvent.click(screen.getByRole('button', { name: 'New threat' }));
  fireEvent.change(screen.getByPlaceholderText('An attacker can ...'), { target: { value: 'Draft' } });
  fireEvent.click(screen.getByRole('tab', { name: /ampering/ }));
  expect(screen.getByRole('tab', { name: /ampering/ })).toHaveAttribute('aria-selected', 'true');
  expect(screen.getByPlaceholderText('An attacker can ...')).toHaveValue('Draft');
});

test('a failed load of the threat model is shown', async () => {
  global.fetch = vi.fn(async () => ({ ok: false, status: 500, json: async () => ({}) }));
  render(<ThreatModelModal {...props} />);
  expect(await screen.findByText('Failed to load threat model')).toBeInTheDocument();
});

test('closing with an unsaved note asks first', async () => {
  const handleClose = vi.fn();
  render(<SecurityControlsModal {...props} handleClose={handleClose} />);
  await loaded();
  fireEvent.click(entries()[0]);
  fireEvent.change(screen.getByPlaceholderText(/^Document configuration/), { target: { value: 'WAF in front' } });
  fireEvent.click(screen.getByRole('button', { name: 'Close' }));
  expect(handleClose).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', { name: 'Save and close' }));
  await waitFor(() => expect(handleClose).toHaveBeenCalled());
  expect(writes()).toHaveLength(1);
});
