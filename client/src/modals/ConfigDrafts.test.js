import React from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import ArjunConfigModal from './ArjunConfigModal';
import ConfigureHttpxModal from './ConfigureHttpxModal';
import ConfigureMetaDataModal from './ConfigureMetaDataModal';
import NucleiConfigModal from './NucleiConfigModal';
import ToolsPage from '../workspace/ToolsPage';
import X8ConfigModal from './X8ConfigModal';

const A = { id: 'a', scope_target: 'a.test' };
const B = { id: 'b', scope_target: 'b.test' };

const answer = (body, status = 200) => ({
  ok: status < 400,
  status,
  json: async () => body,
  text: async () => '',
});
const posts = () => global.fetch.mock.calls.filter(([, init]) => init?.method === 'POST');
const saveButton = () => screen.getByRole('button', { name: /^Save/ });

describe('metadata settings', () => {
  const URLS = [{ id: 1, url: 'https://one.a.test' }, { id: 2, url: 'https://two.a.test' }];
  const view = (extra) => <ConfigureMetaDataModal show handleClose={() => {}} onSaveConfig={() => {}} {...extra} />;

  test('selects every URL when the list arrives after the dialog opened', async () => {
    const onSaveConfig = vi.fn();
    const { rerender } = render(view({ targetURLs: [], onSaveConfig }));
    await waitFor(() => expect(saveButton()).toHaveTextContent('Save (0 URLs)'));
    rerender(view({ targetURLs: URLS, onSaveConfig }));
    await waitFor(() => expect(saveButton()).toHaveTextContent('Save (2 URLs)'));
    expect(screen.queryByText(/Unsaved changes/)).not.toBeInTheDocument();
    fireEvent.click(saveButton());
    await waitFor(() => expect(onSaveConfig).toHaveBeenCalledWith(expect.objectContaining({ urls: [1, 2] })));
  });

  test('keeps a step that was changed before the list arrived', async () => {
    const onSaveConfig = vi.fn();
    const { rerender } = render(view({ targetURLs: [], onSaveConfig }));
    await waitFor(() => expect(saveButton()).toHaveTextContent('Save (0 URLs)'));
    fireEvent.click(screen.getByRole('tab', { name: /Options/ }));
    fireEvent.click(screen.getByLabelText('Katana crawl for endpoints'));
    rerender(view({ targetURLs: URLS, onSaveConfig }));
    await waitFor(() => expect(saveButton()).toHaveTextContent('Save (2 URLs)'));
    fireEvent.click(saveButton());
    await waitFor(() => expect(onSaveConfig).toHaveBeenCalled());
    expect(onSaveConfig.mock.calls[0][0]).toMatchObject({ urls: [1, 2], steps: { katana: true } });
  });

  test('keeps a stored selection', async () => {
    const currentConfig = { urls: [2], steps: {} };
    const { rerender } = render(view({ targetURLs: [], currentConfig }));
    rerender(view({ targetURLs: URLS, currentConfig }));
    await waitFor(() => expect(saveButton()).toHaveTextContent('Save (1 URL)'));
  });
});

describe('metadata settings on the server', () => {
  const URLS = [{ id: 1, url: 'https://one.a.test' }];
  const view = (extra) => (
    <ConfigureMetaDataModal show handleClose={() => {}} activeTarget={A} targetURLs={URLS} {...extra} />
  );
  const katana = () => screen.findByLabelText('Katana crawl for endpoints');
  const openOptions = () => fireEvent.click(screen.getByRole('tab', { name: /Options/ }));

  test('the steps saved for a target are shown again after a reload', async () => {
    const stored = {};
    global.fetch = vi.fn(async (url, init) => {
      if (init?.method === 'POST') Object.assign(stored, JSON.parse(init.body).settings);
      return answer({ settings: stored });
    });
    const { unmount } = render(view());
    await waitFor(() => expect(saveButton()).toBeEnabled());
    openOptions();
    fireEvent.click(await katana());
    fireEvent.click(saveButton());
    expect(await screen.findByText(/^Saved\./)).toBeInTheDocument();
    expect(posts()[0][0]).toBe('/api/wildcard-tools/a/metadata/settings');
    expect(stored).toEqual({ runScreenshots: true, runKatana: true, runFfuf: false, runTech: true, runSSL: true });
    unmount();

    render(view());
    await waitFor(() => expect(saveButton()).toBeEnabled());
    openOptions();
    expect(await katana()).toBeChecked();
  });

  test('a refused save is shown as an error', async () => {
    global.fetch = vi.fn(async (url, init) => answer({ settings: {} }, init?.method === 'POST' ? 500 : 200));
    const onSaveConfig = vi.fn();
    render(view({ onSaveConfig }));
    await waitFor(() => expect(saveButton()).toBeEnabled());
    fireEvent.click(saveButton());
    expect(await screen.findByText('Could not save the metadata settings.')).toBeInTheDocument();
    expect(onSaveConfig).not.toHaveBeenCalled();
  });
});

describe('httpx settings', () => {
  const view = (extra) => <ConfigureHttpxModal show handleClose={() => {}} activeTarget={A} {...extra} />;
  const stored = { a: { ports: [11] }, b: { ports: [22] } };

  beforeEach(() => {
    global.fetch = vi.fn(async (url) => answer(stored[String(url).split('/').pop()]));
  });

  test('a target change loads the settings of the new target', async () => {
    const onSaveConfig = vi.fn(async () => true);
    const { rerender } = render(view({ onSaveConfig }));
    await screen.findByLabelText('Remove port 11');
    rerender(view({ onSaveConfig, activeTarget: B }));
    await screen.findByLabelText('Remove port 22');
    fireEvent.click(saveButton());
    await waitFor(() => expect(onSaveConfig).toHaveBeenCalledTimes(1));
    expect(onSaveConfig.mock.calls[0][0].ports).toEqual([22]);
    expect(await screen.findByText(/^Saved\./)).toBeInTheDocument();
  });

  test('a refused save is shown as an error', async () => {
    render(view({ onSaveConfig: async () => false }));
    await screen.findByLabelText('Remove port 11');
    fireEvent.click(saveButton());
    expect(await screen.findByText('Could not save the httpx settings.')).toBeInTheDocument();
    expect(screen.queryByText(/^Saved\./)).not.toBeInTheDocument();
  });

  test('nothing stored means the defaults, a failed load cannot be saved', async () => {
    global.fetch = vi.fn(async () => answer({}));
    const { unmount } = render(view());
    await screen.findByLabelText('Remove port 443');
    expect(saveButton()).toBeEnabled();
    unmount();

    const onSaveConfig = vi.fn();
    global.fetch = vi.fn(async () => answer({}, 500));
    render(view({ onSaveConfig }));
    await screen.findByText('Could not load the httpx settings for this target.');
    expect(saveButton()).toBeDisabled();
    fireEvent.click(saveButton());
    expect(onSaveConfig).not.toHaveBeenCalled();
  });
});

describe.each([
  ['Arjun', ArjunConfigModal, 'GET', 'arjun'],
  ['x8', X8ConfigModal, 'query', 'x8'],
])('%s settings', (_name, Dialog, mode, tool) => {
  test('script endpoints added by a save are shown as selected', async () => {
    let scripts = false;
    global.fetch = vi.fn(async (input, init) => {
      const url = String(input);
      if (init?.method === 'POST') {
        scripts = JSON.parse(init.body).includeScripts;
        return answer({});
      }
      if (url.includes('/preview')) {
        const row = (id, path) => ({ endpoint_id: id, path, method: 'GET', mode, auto_mode: mode, enabled: true });
        const requests = [row('e1', '/one'), ...(scripts ? [row('e2', '/app.js')] : [])];
        return answer({ passes: [{ mode, endpoint_count: requests.length, requests }] });
      }
      return answer({ includeScripts: scripts });
    });
    render(<Dialog show handleClose={() => {}} activeTarget={A} />);
    await waitFor(() => expect(saveButton()).toHaveTextContent('Save (1 endpoint)'));
    fireEvent.click(await screen.findByLabelText('Include JavaScript bundles'));
    fireEvent.click(saveButton());

    await waitFor(() => expect(saveButton()).toHaveTextContent('Save (2 endpoints)'));
    expect(posts().map(([url]) => url)).toEqual([`/api/${tool}-config/a`]);
    expect(screen.getByText(/^Saved\./)).toBeInTheDocument();
    expect(screen.queryByText(/Unsaved changes/)).not.toBeInTheDocument();
  });
});

test('x8 shows a stored body override and can remove it', async () => {
  const places = { body: { bodyType: 'urlencoded', bodyTemplate: '{"data":{%s}}' } };
  global.fetch = vi.fn(async (input) => answer(String(input).includes('/preview') ? { passes: [] } : { places }));
  render(<X8ConfigModal show handleClose={() => {}} activeTarget={A} />);
  await waitFor(() => expect(saveButton()).toBeEnabled());
  fireEvent.click(screen.getByRole('tab', { name: /Options/ }));
  expect(document.getElementById('x8-ovr-body-bodyTemplate')).toBeNull();
  fireEvent.click(screen.getByRole('radio', { name: 'body' }));

  expect(document.getElementById('x8-ovr-body-bodyType')).toHaveValue('urlencoded');
  expect(document.getElementById('x8-ovr-body-bodyTemplate')).toHaveValue('{"data":{%s}}');
  fireEvent.change(document.getElementById('x8-ovr-body-bodyType'), { target: { value: '' } });
  fireEvent.change(document.getElementById('x8-ovr-body-bodyTemplate'), { target: { value: '' } });
  fireEvent.click(saveButton());
  await waitFor(() => expect(posts()).toHaveLength(1));
  expect(JSON.parse(posts()[0][1].body).places).toEqual({});
});

describe('Nuclei settings', () => {
  const URLS = ['https://one.a.test', 'https://two.a.test'];
  const open = (config, extra = {}) => {
    global.fetch = vi.fn(async (input) => {
      const url = String(input);
      if (url.includes('/nuclei-config/')) return answer(config);
      if (url.includes('/wildcard-nuclei-targets')) return answer({ targets: URLS });
      if (url.includes('/nuclei/settings')) {
        return answer({ options: { rl: { label: 'Rate' } }, would_add_args: ['-rl', '42'], container: 'nuclei-box' });
      }
      return answer({});
    });
    render(<NucleiConfigModal show handleClose={() => {}} activeTarget={A} mode="wildcard" {...extra} />);
  };

  test('the automatic targets are the selection when none are stored', async () => {
    open({ targets: [] }, { autoTargets: URLS });
    await waitFor(() => expect(saveButton()).toBeEnabled());
    fireEvent.click(saveButton());
    await waitFor(() => expect(posts()).toHaveLength(1));
    expect(JSON.parse(posts()[0][1].body).targets).toEqual(URLS);
  });

  test('stored targets win over the automatic ones', async () => {
    open({ targets: [URLS[1]] }, { autoTargets: URLS });
    await waitFor(() => expect(saveButton()).toBeEnabled());
    fireEvent.click(saveButton());
    await waitFor(() => expect(posts()).toHaveLength(1));
    expect(JSON.parse(posts()[0][1].body).targets).toEqual([URLS[1]]);
  });

  test('What runs shows the real arguments', async () => {
    open({});
    await waitFor(() => expect(saveButton()).toBeEnabled());
    fireEvent.click(screen.getByRole('tab', { name: /What runs/ }));
    expect(await screen.findByText('-rl 42')).toBeInTheDocument();
    const urls = global.fetch.mock.calls.map(([url]) => String(url));
    expect(urls).toContain('/api/wildcard-tools/a/nuclei/settings');
    expect(urls.filter((url) => url.includes('undefined'))).toEqual([]);
  });
});

test('proxy settings cannot be saved after the stored settings failed to load', async () => {
  global.fetch = vi.fn(async () => answer({}, 502));
  render(<ToolsPage />);
  expect(await screen.findByText(/Could not load Burp Suite settings/)).toBeInTheDocument();
  const save = screen.getByRole('button', { name: 'Save proxy settings' });
  expect(save).toBeDisabled();
  fireEvent.click(save);
  expect(posts()).toEqual([]);
});
