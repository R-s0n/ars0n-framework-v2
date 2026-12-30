import React from 'react';
import { describe, it, expect, vi, afterEach, beforeEach } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import AddCustomToolPage from './AddCustomToolPage';
import LibraryPage from './LibraryPage';
import WorkflowEditorPage from './WorkflowEditorPage';
import WorkflowPane from './WorkflowPane';
import Toolbar from '../shell/Toolbar';
import { WorkspaceContext } from './WorkspaceContext';
import { ConfirmProvider } from '../components/ui';
import { resolveEffectiveWorkflow } from './sections/customWorkflow';
import {
  customToolWorkflows,
  extractCustomPlaceholders,
  parseToolDocumentText,
  toolSpecToYaml,
} from './shared/customToolHelpers';

let mockAuthState = {
  user: { id: 'u-1', role: 'admin', email: 'admin@northwind.example' },
  isAdmin: true,
  customToolsEnabled: true,
  logout: vi.fn(),
};

vi.mock('../contexts/AuthContext', () => ({
  useAuth: () => mockAuthState,
}));

const TLSX_TOOL = {
  id: '11111111-1111-4111-8111-111111111111',
  slug: 'tlsx',
  image: 'docker.io/projectdiscovery/tlsx@sha256:6ee6a07c5a633149d5e0482c6df654c9975be97bb7733ec91faaa72a7940295b',
  version: 1,
  workflows: ['wildcard'],
  spec: {
    format: 'ars0n-tool',
    version: 1,
    name: 'tlsx',
    about: "Reads the names on each server's certificate.",
    image: 'docker.io/projectdiscovery/tlsx:v1.5.0@sha256:6ee6a07c5a633149d5e0482c6df654c9975be97bb7733ec91faaa72a7940295b',
    takes: 'subdomains',
    gives: 'subdomains',
    feed: 'file',
    command: '-l {targets} -san -silent -p {port}',
    settings: [{ key: 'port', label: 'Port', kind: 'text', default: '443' }],
    read: { mode: 'lines' },
    minutes: 30,
    size_bytes: 18 * 1024 * 1024,
  },
};

const COMPANY_TOOL = {
  id: '22222222-2222-4222-8222-222222222222',
  slug: 'asnmap',
  image: 'docker.io/projectdiscovery/asnmap@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  version: 1,
  workflows: ['company'],
  spec: {
    format: 'ars0n-tool',
    version: 1,
    name: 'asnmap',
    about: 'Finds network ranges for a company.',
    image: 'docker.io/projectdiscovery/asnmap:v1.1.0@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    takes: 'target',
    gives: 'network_ranges',
    feed: 'file',
    command: '-l {targets}',
    settings: [],
    read: { mode: 'lines' },
    minutes: 15,
  },
};

const SAMPLE_STEP_TMPL = {
  id: '33333333-3333-4333-8333-333333333333',
  title: 'Certificate names',
  note: 'Check certificate SANs for hidden subdomains.',
  tools: [{ tool_id: TLSX_TOOL.id, settings: { port: '443' } }],
};

beforeEach(() => {
  mockAuthState = {
    user: { id: 'u-1', role: 'admin', email: 'admin@northwind.example' },
    isAdmin: true,
    customToolsEnabled: true,
    logout: vi.fn(),
  };
  global.fetch = vi.fn(async (url) => {
    const u = String(url);
    if (u.startsWith('/api/flow-config/') && u.endsWith('/engagement')) {
      return {
        ok: true,
        json: async () => ({
          effective: { custom_header_name: 'X-Bug-Bounty', custom_header_value: 'northwind', max_rps: 10 },
          overrides: { max_rps: 10 },
        }),
      };
    }
    if (u.includes('/custom-tools/runs/')) {
      return {
        ok: true,
        json: async () => ({
          scan_id: 'run-1',
          tool_slug: 'tlsx',
          tool_name: 'tlsx',
          tool_version: 1,
          image: TLSX_TOOL.image,
          command: ['-l', '/ars0n/targets.txt', '-san', '-silent', '-p', '443'],
          gives: 'subdomains',
          status: 'success',
          stdout: 'api.northwind.example\nvpn.northwind.example\n',
          stderr: '',
          execution_time: '1.2s',
          item_count: 2,
          items: ['api.northwind.example', 'vpn.northwind.example'],
          created_at: '2026-12-29T12:00:00Z',
        }),
      };
    }
    if (u.includes('/custom-tools/runs')) {
      return {
        ok: true,
        json: async () => ({
          runs: [
            {
              scan_id: 'run-1',
              tool_slug: 'tlsx',
              tool_name: 'tlsx',
              tool_version: 1,
              step_key: 'custom/wf-1/cert-names/tlsx',
              gives: 'subdomains',
              status: 'success',
              execution_time: '1.2s',
              item_count: 2,
              created_at: '2026-12-29T12:00:00Z',
            },
          ],
        }),
      };
    }
    return { ok: true, json: async () => ({}) };
  });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('customToolHelpers', () => {
  it('excludes attack_vectors and maps workflow compatibility accurately', () => {
    expect(customToolWorkflows('subdomains', 'subdomains')).toEqual(['wildcard']);
    expect(customToolWorkflows('target', 'network_ranges')).toEqual(['company']);
    expect(customToolWorkflows('subdomains', 'live_web_servers')).toEqual(['wildcard']);
    expect(customToolWorkflows('network_ranges', 'live_web_servers')).toEqual([]);
    expect(customToolWorkflows('attack_vectors', 'findings')).toEqual([]);
    expect(extractCustomPlaceholders('-l {targets} -c {connections} -p {port} [-H {header}]')).toEqual([
      'connections',
      'port',
    ]);
  });

  it('round-trips a tool spec through YAML cleanly without pulling or saving', () => {
    const yamlText = toolSpecToYaml(TLSX_TOOL.spec);
    expect(yamlText).toContain('format: ars0n-tool');
    expect(yamlText).toContain('name: tlsx');
    const parsed = parseToolDocumentText(yamlText);
    expect(parsed.ok).toBe(true);
    expect(parsed.spec.name).toBe('tlsx');
    expect(parsed.spec.settings[0].key).toBe('port');
  });
});

describe('Feature switch off hides all custom tool UI', () => {
  it('hides Library link in Toolbar and custom step controls in WorkflowEditorPage when disabled', () => {
    mockAuthState.customToolsEnabled = false;
    render(
      <Toolbar
        view="workspace"
        onOpenNotes={vi.fn()}
        onOpenSettings={vi.fn()}
        onOpenAccountSecurity={vi.fn()}
        onOpenTeamAdmin={vi.fn()}
      />
    );
    expect(screen.queryByRole('link', { name: 'Library' })).not.toBeInTheDocument();

    cleanup();
    const wf = { id: 'wf-1', name: 'My WC', base: 'wildcard', can_edit: true, steps: [{ id: 'subdomain-scraping' }] };
    render(
      <WorkspaceContext.Provider value={{ customWorkflows: [wf], customTools: [TLSX_TOOL], customSteps: [SAMPLE_STEP_TMPL] }}>
        <WorkflowEditorPage workflowId="wf-1" initialView="list" />
      </WorkspaceContext.Provider>
    );
    expect(screen.queryByRole('button', { name: 'Your own step' })).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Add your own tool')).not.toBeInTheDocument();
  });
});

describe('AddCustomToolPage', () => {
  it('auto-creates setting rows from {word}, hides Attack vectors, shows header/rate hint, lookup and Try it', async () => {
    const ws = {
      customTools: [],
      scopeTargets: [{ id: 't-1', type: 'Wildcard', scope_target: '*.northwind.example' }],
      activeTarget: { id: 't-1', type: 'Wildcard', scope_target: '*.northwind.example' },
      fetchCustomTools: vi.fn(),
    };
    global.fetch = vi.fn(async (url) => {
      const u = String(url);
      if (u.startsWith('/api/flow-config/') && u.endsWith('/engagement')) {
        return {
          ok: true,
          json: async () => ({
            effective: { custom_header_name: 'X-Scope', custom_header_value: 'nw', max_rps: 5 },
            overrides: { max_rps: 5 },
          }),
        };
      }
      if (u.includes('/custom-tools/lookup')) {
        return {
          ok: true,
          json: async () => ({
            image: 'docker.io/projectdiscovery/tlsx:v1.5.0',
            pinned_image: TLSX_TOOL.image,
            digest: 'sha256:6ee6a07c5a633149d5e0482c6df654c9975be97bb7733ec91faaa72a7940295b',
            registry: 'docker.io',
            size_bytes: 18 * 1024 * 1024,
          }),
        };
      }
      if (u.includes('/custom-tools/test')) {
        return {
          ok: true,
          json: async () => ({
            inputs_used: ['api.northwind.example'],
            exit_code: 0,
            raw_stdout: 'vpn.northwind.example\n',
            raw_stderr: '',
            parsed_items: ['vpn.northwind.example'],
          }),
        };
      }
      return { ok: true, json: async () => ({}) };
    });

    render(
      <WorkspaceContext.Provider value={ws}>
        <AddCustomToolPage onBack={vi.fn()} />
      </WorkspaceContext.Provider>
    );

    // Attack vectors must not appear in Takes or Gives.
    expect(screen.queryByRole('option', { name: /Attack vectors/i })).not.toBeInTheDocument();

    // Header/rate notice appears because active target has custom header and rate limit.
    await waitFor(() => {
      expect(screen.getByTestId('ct-header-rate-notice')).toBeInTheDocument();
    });

    // Enter image and Look it up.
    fireEvent.change(screen.getByLabelText('Public Docker image'), {
      target: { value: 'docker.io/projectdiscovery/tlsx:v1.5.0' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Look it up' }));
    await waitFor(() => {
      expect(screen.getByText(/Found on Docker Hub, 18 MB\. Locked to this exact version \(6ee6a07c5a63\)\./)).toBeInTheDocument();
    });

    // Typing a new {word} auto-creates a settings row.
    const cmdBox = screen.getByLabelText(/Command\. Put/i);
    fireEvent.change(cmdBox, { target: { value: '-l {targets} -p {port}' } });
    expect(screen.getByText('{port}')).toBeInTheDocument();

    // Switch preview tab to "As a file" and verify YAML.
    fireEvent.click(screen.getByRole('tab', { name: 'As a file' }));
    expect(screen.getByTestId('ct-preview-yaml').textContent).toContain('format: ars0n-tool');

    // Run Try it and inspect raw vs understood side by side.
    fireEvent.click(screen.getByRole('button', { name: /Run on 3 subdomains/i }));
    await waitFor(() => {
      expect(screen.getByTestId('ct-try-raw').textContent).toContain('vpn.northwind.example');
      expect(screen.getByTestId('ct-try-parsed').textContent).toContain('vpn.northwind.example');
    });

    // Safety sentence is shown.
    expect(screen.getByText(/This runs someone else's program on your computer\./)).toBeInTheDocument();
  });
});

describe('LibraryPage and WorkflowEditorPage custom steps/tools', () => {
  it('shows Yours label, image-stays warning on delete, and filters tools by workflow base in editor', async () => {
    const wf = {
      id: 'wf-1',
      name: 'My Wildcard',
      base: 'wildcard',
      can_edit: true,
      steps: [{ id: 'subdomain-scraping' }],
    };
    const ws = {
      customWorkflows: [wf],
      customTools: [TLSX_TOOL, COMPANY_TOOL],
      customSteps: [SAMPLE_STEP_TMPL],
      fetchCustomTools: vi.fn(),
      fetchCustomSteps: vi.fn(),
    };

    render(
      <ConfirmProvider>
        <WorkspaceContext.Provider value={ws}>
          <LibraryPage onAddTool={vi.fn()} onEditTool={vi.fn()} />
        </WorkspaceContext.Provider>
      </ConfirmProvider>
    );

    expect(screen.getAllByText('Yours').length).toBeGreaterThanOrEqual(2);
    fireEvent.click(screen.getAllByRole('button', { name: 'Delete' })[0]);
    await waitFor(() => {
      expect(screen.getByText(/stays on your computer/i)).toBeInTheDocument();
    });

    cleanup();
    render(
      <WorkspaceContext.Provider value={ws}>
        <WorkflowEditorPage workflowId="wf-1" initialView="list" />
      </WorkspaceContext.Provider>
    );

    // Only Wildcard-fitting tool (tlsx) appears in the Add your own tool picker, not Company-only asnmap.
    const picker = screen.getByLabelText('Add your own tool');
    expect(picker.textContent).toContain('tlsx');
    expect(picker.textContent).not.toContain('asnmap');

    // Add a custom step from Library template.
    fireEvent.click(screen.getByRole('button', { name: 'Your own step' }));
    fireEvent.click(screen.getByRole('button', { name: 'Add copy' }));
    expect(screen.getAllByText('Certificate names').length).toBeGreaterThanOrEqual(1);
  });

  it('renders a kind:"custom" lesson on WorkflowPane with Results modal and What it printed tab', async () => {
    const wfRecord = {
      id: 'wf-1',
      name: 'My Wildcard',
      base: 'wildcard',
      can_edit: true,
      steps: [
        { id: 'subdomain-scraping' },
        {
          id: 'cert-names',
          kind: 'custom',
          title: 'Certificate names',
          note: 'Check SANs on every host.',
          tools: [{ tool_id: TLSX_TOOL.id, settings: { port: '443' } }],
        },
      ],
    };
    const effectiveWf = resolveEffectiveWorkflow('wildcard', wfRecord, [wfRecord]);
    const ws = {
      route: { view: 'workspace', workflow: 'wildcard', sectionId: 'cert-names' },
      activeTarget: { id: 't-1', type: 'Wildcard', scope_target: '*.northwind.example' },
      customTools: [TLSX_TOOL],
      customWorkflows: [wfRecord],
      targetProgress: {
        lessons: [
          {
            path: 'cert-names',
            state: 'done',
            percent: 100,
            steps: [{ key: 'custom/wf-1/cert-names/tlsx', state: 'done' }],
          },
        ],
      },
      refreshTargetProgress: vi.fn(),
    };

    render(
      <WorkspaceContext.Provider value={ws}>
        <WorkflowPane workflow={effectiveWf} />
      </WorkspaceContext.Provider>
    );

    expect(screen.getByText('Check SANs on every host.')).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Results' })).toBeInTheDocument();
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Results' }));
    });
    await waitFor(() => {
      expect(screen.getByText('api.northwind.example')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('tab', { name: 'What it printed' }));
    expect(screen.getByTestId('ct-run-stdout').textContent).toContain('vpn.northwind.example');
  });
});
