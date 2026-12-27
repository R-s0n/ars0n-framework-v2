import React from 'react';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { AuthProvider } from '../contexts/AuthContext';
import SettingsModal from './SettingsModal';

function jsonResponse(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
    text: async () => JSON.stringify(body),
  };
}

function buildFetchMock({ role = 'admin', reconKeys = [], aiKeys = [] } = {}) {
  return vi.fn(async (input) => {
    const url = String(input);
    if (url.includes('/api/auth/status')) {
      return jsonResponse({
        setup_required: false,
        authenticated: true,
        user: { id: 'u1', email: 'owner@test.local', display_name: 'Owner', role, totp_enabled: false },
      });
    }
    if (url.includes('/api/user/settings')) {
      return jsonResponse({
        amass_rate_limit: 10,
        httpx_rate_limit: 150,
        subfinder_rate_limit: 0,
        shuffledns_rate_limit: 10000,
        katana_rate_limit: 150,
        nuclei_rate_limit: 150,
        nuclei_screenshot_rate_limit: 5,
        ffuf_rate_limit: 0,
        custom_user_agent: '',
        custom_header: '',
        burp_proxy_ip: '127.0.0.1',
        burp_proxy_port: 8080,
        burp_api_ip: '127.0.0.1',
        burp_api_port: 1337,
        burp_api_key: '',
      });
    }
    if (url.includes('/api/api/api-keys')) {
      return jsonResponse(reconKeys);
    }
    if (url.includes('/api/api/ai-api-keys')) {
      return jsonResponse(aiKeys);
    }
    if (url.includes('/api/oob-webhook')) {
      return jsonResponse({ settings: { provider: '', listening_url: '', results_url: '' } });
    }
    if (url.includes('/api/mcp-config')) {
      return jsonResponse({ enabled: true, max_results: 50 });
    }
    return jsonResponse({});
  });
}

describe('SettingsModal (4-A9)', () => {
  const originalFetch = window.fetch;

  afterEach(() => {
    window.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it('shows unified API keys (recon + AI), Data for admins, and Tools link', async () => {
    const onOpenImport = vi.fn();
    const onOpenExport = vi.fn();
    const onOpenTools = vi.fn();

    window.fetch = buildFetchMock({
      role: 'admin',
      reconKeys: [{ id: 1, tool_name: 'Shodan', api_key_name: 'Primary Shodan' }],
      aiKeys: [{ id: 2, provider: 'anthropic', api_key_name: 'Claude Main' }],
    });

    render(
      <AuthProvider>
        <SettingsModal
          show={true}
          handleClose={() => {}}
          initialTab="api-keys"
          onOpenImport={onOpenImport}
          onOpenExport={onOpenExport}
          onOpenTools={onOpenTools}
        />
      </AuthProvider>
    );

    expect(await screen.findByText('Primary Shodan')).toBeInTheDocument();
    expect(screen.getByText('Claude Main')).toBeInTheDocument();

    // Admin sees Data section in rail (with Admin badge)
    const dataBtn = await screen.findByRole('button', { name: /^Data/i });
    fireEvent.click(dataBtn);
    fireEvent.click(screen.getByRole('button', { name: 'Import database' }));
    expect(onOpenImport).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: 'Export data' }));
    expect(onOpenExport).toHaveBeenCalledTimes(1);

    // Tools link under rail hairline opens Tools sheet
    const toolsBtn = screen.getByRole('button', { name: /Tools, opens Tools and utilities/i });
    fireEvent.click(toolsBtn);
    expect(onOpenTools).toHaveBeenCalledTimes(1);
  });

  it('hides Data tab from non-admin members and opens AddApiKeyModal', async () => {
    window.fetch = buildFetchMock({ role: 'member' });

    render(
      <AuthProvider>
        <SettingsModal show={true} handleClose={() => {}} initialTab="api-keys" />
      </AuthProvider>
    );

    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Add API key' })).toBeInTheDocument();
    });

    expect(screen.queryByRole('button', { name: 'Data' })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Add API key' }));
    expect(await screen.findByRole('heading', { name: /Add API key/i })).toBeInTheDocument();
  });

  it('says what to do with an App ID and secret of Censys, and asks for a token and an organization', async () => {
    const base = buildFetchMock({
      reconKeys: [{
        id: 'k-old', tool_name: 'Censys', api_key_name: 'Old key', key_values: { app_id: '**1234', app_secret: '**5678' },
        created_at: '2026-01-02T10:00:00Z', is_selected: true,
      }],
    });
    const saved = [];
    window.fetch = vi.fn(async (input, init) => {
      if (init?.method !== 'POST') return base(input, init);
      saved.push(JSON.parse(init.body));
      return jsonResponse({}, 201);
    });
    const onApiKeySelected = vi.fn();
    render(
      <AuthProvider>
        <SettingsModal show handleClose={() => {}} initialTab="api-keys" onApiKeySelected={onApiKeySelected} />
      </AuthProvider>
    );
    expect(await screen.findByText(/no longer accepts an App ID and secret.*then delete Old key/)).toBeInTheDocument();
    expect(onApiKeySelected).toHaveBeenCalledWith(false, 'censys');

    fireEvent.click(screen.getByRole('button', { name: 'Add Censys key' }));
    const dialog = (await screen.findByRole('heading', { name: /Add API key/i })).closest('[role="dialog"]');
    expect(within(dialog).getByText(/Censys only lets paid plans search/)).toBeInTheDocument();
    const submit = within(dialog).getByRole('button', { name: 'Add API key' });
    fireEvent.change(within(dialog).getByLabelText('Key name'), { target: { value: 'New key' } });
    fireEvent.change(within(dialog).getByLabelText('Personal access token'), { target: { value: 'token' } });
    expect(submit).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText('Organization ID'), { target: { value: 'org' } });
    fireEvent.click(submit);
    await waitFor(() => expect(saved).toEqual([
      { tool_name: 'Censys', api_key_name: 'New key', key_values: { api_key: 'token', organization_id: 'org' } },
    ]));
  });

  it('lists a key that cannot be read, and replaces it in place', async () => {
    const calls = [];
    const base = buildFetchMock({
      reconKeys: [
        { id: 'k1', tool_name: 'Shodan', api_key_name: 'Primary Shodan', unreadable: true },
        { id: 'k2', tool_name: 'GitHub', api_key_name: 'Fine' },
      ],
      aiKeys: [{ id: 'k3', provider: 'anthropic', api_key_name: 'Claude Main', unreadable: true }],
    });
    window.fetch = vi.fn(async (input, init = {}) => {
      if (init.method === 'PUT') {
        calls.push([String(input), JSON.parse(init.body)]);
        return jsonResponse({ message: 'ok' });
      }
      return base(input, init);
    });
    render(
      <AuthProvider>
        <SettingsModal show={true} handleClose={() => {}} initialTab="api-keys" />
      </AuthProvider>
    );

    const replace = async (name) => {
      const row = (await screen.findByText(name)).closest('tr');
      expect(within(row).getByText('Cannot be read')).toBeInTheDocument();
      fireEvent.click(within(row).getByRole('button', { name: /actions/i }));
      fireEvent.click(await screen.findByRole('menuitem', { name: 'Replace key' }));
      const dialog = (await screen.findByRole('heading', { name: /^Replace/ })).closest('.modal-content');
      expect(within(dialog).getByLabelText('Key name')).toHaveValue(name);
      expect(within(dialog).queryByRole('radiogroup')).not.toBeInTheDocument();
      fireEvent.change(within(dialog).getByLabelText(/^API key/i), { target: { value: 'new-value' } });
      fireEvent.click(within(dialog).getByRole('button', { name: 'Replace key' }));
      await screen.findByText(new RegExp(`Replaced .* key "${name}"`));
    };
    await replace('Primary Shodan');
    await replace('Claude Main');
    expect(calls).toEqual([
      ['/api/api/api-keys/k1', { api_key_name: 'Primary Shodan', api_key_value: '{"api_key":"new-value"}' }],
      ['/api/api/ai-api-keys/k3', { provider: 'Anthropic', api_key_name: 'Claude Main', key_values: { api_key: 'new-value' } }],
    ]);
    expect(within(screen.getByText('Fine').closest('tr')).queryByText('Cannot be read')).not.toBeInTheDocument();
  });

  it('saves the chosen key on the server and takes over the choice of this browser', async () => {
    const key = (name, day) => ({
      id: `k-${name}`, tool_name: 'GitHub', api_key_name: name, key_values: { api_key: '****' },
      created_at: `2026-12-0${day}T10:00:00Z`, is_selected: false,
    });
    localStorage.setItem('selectedApiKey_GitHub', 'one');
    const base = buildFetchMock({ reconKeys: [key('one', 1), key('two', 2), key('three', 3)] });
    const selected = [];
    let refuse = false;
    window.fetch = vi.fn(async (input, init) => {
      const match = String(input).match(/api-keys\/(.+)\/select$/);
      if (!match) return base(input, init);
      if (refuse) return jsonResponse({ message: 'Could not save the key choice. Try again.' }, 500);
      selected.push(`${init.method} ${match[1]}`);
      return jsonResponse({});
    });
    render(
      <AuthProvider>
        <SettingsModal show handleClose={() => {}} initialTab="api-keys" />
      </AuthProvider>
    );

    const choice = await screen.findByRole('radiogroup', { name: 'Key for GitHub' });
    expect(selected).toEqual(['PUT k-one']);
    expect(localStorage.getItem('selectedApiKey_GitHub')).toBeNull();
    expect(within(choice).getByRole('radio', { name: 'one' })).toBeChecked();

    fireEvent.click(within(choice).getByRole('radio', { name: 'three' }));
    refuse = true;
    fireEvent.click(screen.getByRole('button', { name: 'Save key choices' }));
    expect(await screen.findByText(/^Could not save key choices/)).toBeInTheDocument();
    refuse = false;
    fireEvent.click(screen.getByRole('button', { name: 'Save key choices' }));
    expect(await screen.findByText('Saved key choices.')).toBeInTheDocument();
    expect(selected).toEqual(['PUT k-one', 'PUT k-three']);
  });

  const failOn = (paths) => {
    const base = buildFetchMock();
    window.fetch = vi.fn(async (input, init) =>
      paths.some((p) => String(input).endsWith(p)) ? jsonResponse({}, 502) : base(input, init)
    );
  };

  it('keeps the stored key choice and says so when the keys do not load', async () => {
    localStorage.setItem('selectedApiKey_GitHub', 'two');
    const onApiKeySelected = vi.fn();
    failOn(['/api/api/api-keys']);
    render(
      <AuthProvider>
        <SettingsModal show handleClose={() => {}} initialTab="api-keys" onApiKeySelected={onApiKeySelected} />
      </AuthProvider>
    );

    expect(await screen.findByText('Could not load API keys: HTTP 502')).toBeInTheDocument();
    expect(localStorage.getItem('selectedApiKey_GitHub')).toBe('two');
    expect(onApiKeySelected).not.toHaveBeenCalled();
    localStorage.removeItem('selectedApiKey_GitHub');
  });

  it.each([
    ['rate-limits', '/api/user/settings', 'Save rate limits'],
    ['custom-http', '/api/user/settings', 'Save custom HTTP'],
    ['oob-webhook', '/api/oob-webhook', 'Save OOB settings'],
    ['mcp-server', '/api/mcp-config', 'Save MCP settings'],
  ])('does not let %s be saved after the settings failed to load', async (tab, path, saveLabel) => {
    failOn([path]);
    render(
      <AuthProvider>
        <SettingsModal show handleClose={() => {}} initialTab={tab} />
      </AuthProvider>
    );

    expect(await screen.findByText(/^Could not load .*HTTP 502$/)).toBeInTheDocument();
    const save = screen.getByRole('button', { name: saveLabel });
    expect(save).toBeDisabled();
    fireEvent.click(save);
    expect(window.fetch.mock.calls.filter(([, init]) => init?.method === 'POST')).toEqual([]);

    window.fetch = buildFetchMock();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(screen.getByRole('button', { name: saveLabel })).toBeEnabled());
  });

  it('shows the MCP address as text and saves the limits without a port', async () => {
    const posted = [];
    const base = buildFetchMock();
    window.fetch = vi.fn((url, init) => {
      if (url === '/api/mcp-config/health') {
        return jsonResponse({ online: true, enabled: false, tools: 163 });
      }
      if (url === '/api/mcp-config') {
        if (init?.method === 'POST') posted.push(JSON.parse(init.body));
        return jsonResponse({ enabled: true, port: 4444, max_results: 50, result_truncation_length: 3000 });
      }
      return base(url, init);
    });
    render(
      <AuthProvider>
        <SettingsModal show handleClose={() => {}} initialTab="mcp-server" />
      </AuthProvider>
    );

    expect(await screen.findByText(/http:\/\/127\.0\.0\.1:3001\/mcp/)).toBeInTheDocument();
    expect(screen.queryByLabelText('Port')).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Results per query'), { target: { value: '25' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save MCP settings' }));
    await waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toEqual({ enabled: true, max_results: 25, result_truncation_length: 3000 });

    fireEvent.click(screen.getByRole('button', { name: 'Check status' }));
    expect(await screen.findByText(/^Turned off\./)).toBeInTheDocument();
  });

  it('says why a custom header was refused', async () => {
    const base = buildFetchMock();
    window.fetch = vi.fn(async (input, init) => (init?.method === 'POST'
      ? jsonResponse({ error: 'invalid_custom_header', message: 'The custom header needs a name, a colon and a value on one line.' }, 400)
      : base(input, init)));
    render(
      <AuthProvider>
        <SettingsModal show handleClose={() => {}} initialTab="custom-http" />
      </AuthProvider>
    );
    fireEvent.change(await screen.findByLabelText('Custom header'), { target: { value: 'nope' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save custom HTTP' }));
    expect(await screen.findByText(/needs a name, a colon and a value/)).toBeInTheDocument();
  });

  it('shows a saved webhook key only for the provider it was saved for', async () => {
    const base = buildFetchMock();
    window.fetch = vi.fn(async (input, init) => (String(input).endsWith('/api/oob-webhook')
      ? jsonResponse({ settings: { provider: 'rs0n_io', has_api_key: true, api_key_preview: 'rsk_...42ab', results_url: 'https://api.example.com' } })
      : base(input, init)));
    render(
      <AuthProvider>
        <SettingsModal show handleClose={() => {}} initialTab="oob-webhook" />
      </AuthProvider>
    );
    expect(await screen.findByText(/Saved: rsk_...42ab/)).toBeInTheDocument();
    fireEvent.click(screen.getByText('Webhook.site', { selector: 'button, button *, label, label *' }));
    expect(screen.queryByText(/Saved:/)).toBeNull();
    expect(screen.queryByRole('button', { name: 'Clear saved secret' })).toBeNull();
  });
});
