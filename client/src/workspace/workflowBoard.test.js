import React from 'react';
import { describe, it, expect, vi, afterEach, beforeEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import WorkflowEditorPage from './WorkflowEditorPage';
import WorkflowsPage from './WorkflowsPage';
import WorkflowPane from './WorkflowPane';
import { WorkspaceContext } from './WorkspaceContext';
import {
  buildWorkflowExportPayload,
  parseImportedWorkflowJson,
  resolveEffectiveWorkflow,
} from './sections/customWorkflow';
import {
  BOARD_NODE_WIDTH,
  addConnectionToRows,
  canConnectSteps,
  computeTidyLayout,
  estimateStepHeight,
  hasSavedBoardPositions,
  wouldCreateCycle,
} from './board/boardLayout';
import { isMovableScanCard, MOVABLE_SCAN_CARDS } from './sections/cardRegistry';

// Mock @xyflow/react cleanly in jsdom so React Flow nodes, edges, and keyboard handlers render synchronously.
vi.mock('@xyflow/react', () => {
  const ReactLib = require('react');
  return {
    useNodesState: (initial) => [...ReactLib.useState(initial), () => {}],
    ReactFlowProvider: ({ children }) => ReactLib.createElement('div', { 'data-testid': 'rf-provider' }, children),
    useReactFlow: () => ({
      fitView: vi.fn(),
      screenToFlowPosition: ({ x, y }) => ({ x, y }),
    }),
    Handle: ({ id, type, 'aria-label': ariaLabel }) =>
      ReactLib.createElement('span', { 'data-handle-id': id, 'data-handle-type': type, 'aria-label': ariaLabel }),
    Position: { Left: 'left', Right: 'right', Top: 'top', Bottom: 'bottom' },
    Background: () => ReactLib.createElement('div', { 'data-testid': 'rf-bg' }),
    Controls: () => ReactLib.createElement('div', { 'data-testid': 'rf-controls' }),
    ReactFlow: ({ nodes = [], edges = [], nodeTypes = {}, children }) => {
      const StepComp = nodeTypes.stepNode;
      return ReactLib.createElement(
        'div',
        { 'data-testid': 'rf-canvas', 'data-node-count': nodes.length, 'data-edge-count': edges.length },
        nodes.map((n) =>
          ReactLib.createElement(
            'div',
            {
              key: n.id,
              'data-rf-node-id': n.id,
              'data-pos-x': n.position?.x,
              'data-pos-y': n.position?.y,
            },
            StepComp ? ReactLib.createElement(StepComp, { id: n.id, data: n.data }) : n.id
          )
        ),
        edges.map((e) =>
          ReactLib.createElement('div', { key: e.id, 'data-rf-edge-id': e.id })
        ),
        children
      );
    },
  };
});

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
  },
};

beforeEach(() => {
  mockAuthState = {
    user: { id: 'u-1', role: 'admin', email: 'admin@northwind.example' },
    isAdmin: true,
    customToolsEnabled: true,
    logout: vi.fn(),
  };
  Object.defineProperty(window, 'innerWidth', { writable: true, configurable: true, value: 1440 });
  global.fetch = vi.fn(async () => ({ ok: true, json: async () => ({}) }));
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('boardLayout own-code engine and card registry', () => {
  it('detects cycles across parent and after combined, and puts depth > 3 lines into after', () => {
    const steps = [
      { id: 's1', parent: null, after: [], enabled: true },
      { id: 's2', parent: 's1', after: [], enabled: true },
      { id: 's3', parent: 's2', after: [], enabled: true },
      { id: 's4', parent: null, after: [], enabled: true },
    ];
    expect(wouldCreateCycle(steps, 's3', 's1')).toBe(true);
    expect(wouldCreateCycle(steps, 's3', 's4')).toBe(false);

    // Connecting s3 -> s4 would create depth 4 if placed in parent, so addConnectionToRows puts it in after!
    const afterDepth4 = addConnectionToRows(steps, 's3', 's4');
    const s4 = afterDepth4.find((s) => s.id === 's4');
    expect(s4.parent).toBeNull();
    expect(s4.after).toEqual(['s3']);

    // Adding a second incoming line to s2 keeps parent as the first line and appends to after.
    const withSecond = addConnectionToRows(afterDepth4, 's4', 's2');
    // Wait: s4 is downstream of s2 so wouldCreateCycle prevents s4->s2; test valid s0->s2 instead.
    const withRoot = addConnectionToRows(
      [{ id: 's0', parent: null, after: [], enabled: true }, ...steps],
      's0',
      's2'
    );
    const s2 = withRoot.find((s) => s.id === 's2');
    expect(s2.parent).toBe('s1');
    expect(s2.after).toEqual(['s0']);
    expect(withSecond.find((s) => s.id === 's2').parent).toBe('s1');

    // Connecting a later step to an earlier root step moves the child subtree after its new parent.
    const reverseRows = [
      { id: 'early', parent: null, after: [], enabled: true },
      { id: 'early-child', parent: 'early', after: [], enabled: true },
      { id: 'late', parent: null, after: [], enabled: true },
    ];
    const reordered = addConnectionToRows(reverseRows, 'late', 'early');
    expect(reordered.map((r) => r.id)).toEqual(['late', 'early', 'early-child']);
    expect(reordered.find((r) => r.id === 'early').parent).toBe('late');
  });

  it('lays out 100 steps with zero overlaps and keeps skip-column wires clear of intermediate steps', () => {
    const steps = [];
    for (let i = 0; i < 100; i += 1) {
      steps.push({
        id: `step-${i}`,
        parent: i > 0 && i % 5 !== 0 ? `step-${i - 1}` : null,
        after: i === 4 ? ['step-0'] : [],
      });
    }
    const layout = computeTidyLayout(steps, new Map(steps.map((s) => [s.id, 1])));
    expect(layout.size).toBe(100);

    // Assert zero bounding-box overlaps across all 100 nodes!
    const rects = steps.map((s) => {
      const p = layout.get(s.id);
      return { id: s.id, x1: p.x, y1: p.y, x2: p.x + BOARD_NODE_WIDTH, y2: p.y + estimateStepHeight(s, 1) };
    });
    for (let i = 0; i < rects.length; i += 1) {
      for (let j = i + 1; j < rects.length; j += 1) {
        const a = rects[i];
        const b = rects[j];
        const overlap = a.x1 < b.x2 && a.x2 > b.x1 && a.y1 < b.y2 && a.y2 > b.y1;
        expect(overlap).toBe(false);
      }
    }

    // Verify skip-column edge step-0 (col 0) -> step-4 (col 4) pushes intermediate step-1 (col 1) below step-0!
    const p0 = layout.get('step-0');
    const p1 = layout.get('step-1');
    expect(p1.y).toBeGreaterThanOrEqual(p0.y + estimateStepHeight(steps[0], 1));
  });

  it('exposes standalone kind:"scan" cards as movable while excluding pipeline cards', () => {
    expect(MOVABLE_SCAN_CARDS.length).toBeGreaterThanOrEqual(46);
    expect(isMovableScanCard('wildcard/active-enumeration/amass', 'wildcard')).toBe(true);
    expect(isMovableScanCard('company/network-ranges/amass-intel', 'company')).toBe(true);
    expect(isMovableScanCard('company/network-ranges/amass-intel', 'wildcard')).toBe(false);
    expect(isMovableScanCard('wildcard/consolidate-round-1/httpx', 'wildcard')).toBe(false);
    expect(isMovableScanCard('wildcard/consolidate-round-1/pipeline', 'wildcard')).toBe(false);
    expect(canConnectSteps(
      { id: 'a', kind: 'custom', tools: [] },
      { id: 'a', kind: 'custom', tools: [] },
      [],
      {}
    ).ok).toBe(false);
  });
});

describe('WorkflowEditorPage board mode, 100 steps, keyboard control, 50-step Undo/Redo, and <900px list fallback', () => {
  it('opens an old workflow without saved positions cleanly via Tidy up without calling PUT or dirtying', async () => {
    const oldWf = {
      id: 'wf-old',
      name: 'Old Wildcard',
      base: 'wildcard',
      can_edit: true,
      steps: [
        { id: 'subdomain-scraping', parent: null },
        { id: 'consolidate-round-1', parent: null },
      ],
    };
    expect(hasSavedBoardPositions(oldWf.steps)).toBe(false);

    render(
      <WorkspaceContext.Provider value={{ customWorkflows: [oldWf], customTools: [TLSX_TOOL], customSteps: [] }}>
        <WorkflowEditorPage workflowId="wf-old" onBack={vi.fn()} onOpenEditor={vi.fn()} />
      </WorkspaceContext.Provider>
    );

    const board = await screen.findByTestId('workflow-board-editor');
    expect(board).toBeInTheDocument();
    // Zero network saves on open; Undo is disabled because nothing was mutated.
    expect(global.fetch).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Undo' })).toBeDisabled();
  });

  it('supports full keyboard control, 50+ Undo/Redo steps including Tidy up, and renders 100 steps', async () => {
    const hundredSteps = Array.from({ length: 100 }, (_, i) => ({
      id: `step-${i + 1}`,
      kind: 'custom',
      parent: null,
      title: `Step ${i + 1}`,
      tools: [],
      x: 40 + (i % 10) * 260,
      y: 40 + Math.floor(i / 10) * 220,
    }));
    const bigWf = {
      id: 'wf-100',
      name: 'Hundred Steps',
      base: 'wildcard',
      can_edit: true,
      steps: hundredSteps,
    };

    render(
      <WorkspaceContext.Provider value={{ customWorkflows: [bigWf], customTools: [TLSX_TOOL], customSteps: [] }}>
        <WorkflowEditorPage workflowId="wf-100" onBack={vi.fn()} onOpenEditor={vi.fn()} />
      </WorkspaceContext.Provider>
    );

    const canvas = await screen.findByTestId('rf-canvas');
    expect(canvas.getAttribute('data-node-count')).toBe('100');

    // Keyboard select step-1 via Choose a step picker.
    fireEvent.change(screen.getByLabelText('Choose a step'), { target: { value: 'step-1' } });
    const step1Node = document.querySelector('[data-step-node="step-1"]');
    expect(step1Node).toBeTruthy();

    // Perform 51 arrow-key moves (tests >= 50 changes in Undo/Redo stack!).
    for (let i = 0; i < 51; i += 1) {
      fireEvent.keyDown(step1Node, { key: 'ArrowRight' });
    }
    expect(screen.getByTestId('board-status').textContent).toMatch(/Moved Step 1 to/i);

    // Add tool by keyboard via inspector picker.
    fireEvent.change(screen.getByLabelText('Add tool'), { target: { value: `ct:${TLSX_TOOL.id}` } });
    fireEvent.click(screen.getByRole('button', { name: 'Add tool' }));
    expect(screen.getByTestId('board-status').textContent).toMatch(/tlsx added to Step 1/i);

    // Connect step-1 to step-2 by keyboard via Connect to picker (re-select step-1 first since tool was selected).
    fireEvent.change(screen.getByLabelText('Choose a step'), { target: { value: 'step-1' } });
    fireEvent.change(screen.getByLabelText('Connect to'), { target: { value: 'step-2' } });
    fireEvent.click(screen.getByRole('button', { name: 'Connect' }));
    expect(screen.getByTestId('board-status').textContent).toMatch(/Step 1 now feeds Step 2/i);

    // Run Tidy up, then Undo it and Redo it!
    fireEvent.click(screen.getByRole('button', { name: 'Tidy up' }));
    expect(screen.getByTestId('board-status').textContent).toMatch(/Lined up from left to right/i);

    const undoBtn = screen.getByRole('button', { name: 'Undo' });
    const redoBtn = screen.getByRole('button', { name: 'Redo' });
    expect(undoBtn).toBeEnabled();

    // Undo 50 times cleanly!
    for (let i = 0; i < 50; i += 1) {
      fireEvent.click(undoBtn);
    }
    expect(redoBtn).toBeEnabled();
    fireEvent.click(redoBtn);
    expect(screen.getByTestId('board-status').textContent).toMatch(/Redid change/i);

    // Delete focused step-1 via Delete key.
    const nodeAfter = document.querySelector('[data-step-node="step-1"]');
    fireEvent.keyDown(nodeAfter, { key: 'Delete' });
    expect(screen.getByTestId('board-status').textContent).toMatch(/Step 1 removed/i);
  }, 15000);

  it('automatically shows the List editor below 900 pixels', () => {
    Object.defineProperty(window, 'innerWidth', { writable: true, configurable: true, value: 800 });
    const wf = {
      id: 'wf-narrow',
      name: 'Narrow Flow',
      base: 'wildcard',
      can_edit: true,
      steps: [{ id: 'subdomain-scraping', parent: null }],
    };

    render(
      <WorkspaceContext.Provider value={{ customWorkflows: [wf], customTools: [TLSX_TOOL], customSteps: [] }}>
        <WorkflowEditorPage workflowId="wf-narrow" onBack={vi.fn()} onOpenEditor={vi.fn()} />
      </WorkspaceContext.Provider>
    );

    expect(screen.queryByTestId('workflow-board-editor')).not.toBeInTheDocument();
    expect(screen.getByRole('switch', { name: 'Include Subdomain scraping' })).toBeInTheDocument();
  });
});

describe('Moved built-in scan tool keeps its step key and progress on WorkflowPane', () => {
  it('renders moved Amass card inside a custom step with its original completed progress intact', () => {
    const wfRecord = {
      id: 'wf-mv',
      name: 'Moved Tool Flow',
      base: 'wildcard',
      can_edit: true,
      steps: [
        { id: 'active-enumeration', parent: null, off_tools: ['amass'] },
        {
          id: 'my-recon',
          kind: 'custom',
          parent: null,
          title: 'My Recon',
          moved_tools: ['wildcard/active-enumeration/amass'],
          tools: [],
        },
      ],
    };
    const effectiveWf = resolveEffectiveWorkflow('wildcard', wfRecord, [wfRecord]);
    const ws = {
      route: { view: 'workspace', workflow: 'wildcard', sectionId: 'my-recon' },
      activeTarget: { id: 't-1', type: 'Wildcard', scope_target: '*.northwind.example' },
      customTools: [],
      customWorkflows: [wfRecord],
      subdomains: ['www.northwind.example'],
      targetProgress: {
        lessons: [
          {
            path: 'my-recon',
            title: 'My Recon',
            state: 'done',
            percent: 100,
            steps_done: 1,
            steps_total: 1,
            steps: [{ key: 'wildcard/active-enumeration/amass', type: 'scan', state: 'done' }],
          },
        ],
      },
    };

    render(
      <WorkspaceContext.Provider value={ws}>
        <WorkflowPane workflow={effectiveWf} />
      </WorkspaceContext.Provider>
    );

    expect(screen.getByRole('heading', { level: 1, name: 'My Recon' })).toBeInTheDocument();
    expect(screen.getByText('Amass Enum')).toBeInTheDocument();
    expect(screen.getByText('You finished My Recon.')).toBeInTheDocument();
  });
});

describe('Version 3 workflow sharing and import preview modal', () => {
  it('exports version 3 with bundled tools and previews image, command, and gives before saving/pulling', async () => {
    const wf = {
      id: 'wf-v3',
      name: 'Cert Recon',
      base: 'wildcard',
      steps: [
        { id: 'subdomain-scraping', parent: null, x: 32, y: 44 },
        {
          id: 'cert-names',
          kind: 'custom',
          parent: 'subdomain-scraping',
          x: 316,
          y: 44,
          title: 'Certificate names',
          tools: [{ tool_id: TLSX_TOOL.id, settings: { port: '443' } }],
        },
      ],
    };

    const exported = buildWorkflowExportPayload(wf, [wf], [
      { ...TLSX_TOOL, spec: { ...TLSX_TOOL.spec, program: '/bin/tlsx-wrapper' } },
    ]);
    expect(exported.version).toBe(3);
    expect(exported.tools).toHaveLength(1);
    expect(exported.tools[0].spec.image).toBe(TLSX_TOOL.spec.image);

    const parsed = parseImportedWorkflowJson(JSON.stringify(exported));
    expect(parsed.ok).toBe(true);
    expect(parsed.bundledTools).toHaveLength(1);
    expect(parsed.bundledTools[0].gives).toBe('subdomains');

    const fetchMock = vi.fn(async () => ({
      ok: true,
      json: async () => ({ workflow: { id: 'new-wf', name: 'Cert Recon' }, workflows: [{ id: 'new-wf' }] }),
    }));
    global.fetch = fetchMock;

    render(
      <WorkspaceContext.Provider
        value={{
          customWorkflows: [],
          customTools: [],
          fetchCustomWorkflows: vi.fn(),
          fetchCustomTools: vi.fn(),
        }}
      >
        <WorkflowsPage onOpenEditor={vi.fn()} />
      </WorkspaceContext.Provider>
    );

    const input = screen.getByLabelText('Choose workflow JSON file to import');
    const file = new File([JSON.stringify(exported)], 'cert-recon.workflow.json', { type: 'application/json' });
    file.text = async () => JSON.stringify(exported);
    fireEvent.change(input, { target: { files: [file] } });

    // Preview dialog MUST appear with image, command, and gives BEFORE any fetch occurs!
    const preview = await screen.findByTestId('v3-import-tool-preview');
    expect(preview.textContent).toContain(TLSX_TOOL.spec.image);
    expect(preview.textContent).toContain('/bin/tlsx-wrapper -l {targets} -san -silent -p {port}');
    expect(preview.textContent).toContain('port = 443');
    expect(preview.textContent).toContain('Subdomains');
    expect(fetchMock).not.toHaveBeenCalled();

    // Confirm import -> now POST /api/workflows/import runs!
    fireEvent.click(screen.getByRole('button', { name: 'Import workflow' }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        '/api/workflows/import',
        expect.objectContaining({ method: 'POST' })
      );
    });
  });

  it('starts a workflow without steps and opens it', async () => {
    const fetchMock = vi.fn(async () => ({ ok: true, json: async () => ({ id: 'wf-new' }) }));
    global.fetch = fetchMock;
    const onOpenEditor = vi.fn();
    render(
      <WorkspaceContext.Provider
        value={{
          activeTarget: { type: 'Wildcard' },
          customWorkflows: [],
          customTools: [],
          fetchCustomWorkflows: vi.fn(),
          fetchCustomTools: vi.fn(),
        }}
      >
        <WorkflowsPage onOpenEditor={onOpenEditor} />
      </WorkspaceContext.Provider>
    );

    fireEvent.click(screen.getByRole('button', { name: 'New workflow' }));
    const create = await screen.findByRole('button', { name: 'Create workflow' });
    expect(create.disabled).toBe(true);
    expect(screen.getByRole('radio', { name: /^Wildcard/ }).checked).toBe(true);

    fireEvent.change(screen.getByLabelText('Name'), { target: { value: '  Cert recon ' } });
    fireEvent.click(screen.getByRole('radio', { name: /^URL/ }));
    fireEvent.click(create);
    await waitFor(() => expect(onOpenEditor).toHaveBeenCalledWith('wf-new'));
    const [path, init] = fetchMock.mock.calls[0];
    expect(path).toBe('/api/workflows');
    expect(JSON.parse(init.body)).toEqual({ name: 'Cert recon', base: 'url', steps: [] });
  });

  it('says how to begin on an empty board', async () => {
    render(
      <WorkspaceContext.Provider
        value={{ customWorkflows: [{ id: 'wf-new', name: 'Cert recon', base: 'url', steps: [], can_edit: true }], customTools: [], customSteps: [] }}
      >
        <WorkflowEditorPage workflowId="wf-new" onBack={vi.fn()} onOpenEditor={vi.fn()} />
      </WorkspaceContext.Provider>
    );
    expect(await screen.findByText('This workflow has no steps yet')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /^Empty step/ }));
    await waitFor(() => expect(screen.queryByText('This workflow has no steps yet')).toBeNull());

    // A step without its input can be saved, and the missing step is one click away.
    const step = [...document.querySelectorAll('.af-board-lib-item')].find((b) => b.textContent.startsWith('Cross-site scripting'));
    fireEvent.click(step);
    expect(screen.getByRole('button', { name: 'Save workflow' }).disabled).toBe(false);
    fireEvent.click(await screen.findByRole('button', { name: 'Add Consolidate attack vectors' }));
    expect(screen.queryByRole('button', { name: 'Add Consolidate attack vectors' })).toBeNull();
  });

  it('opens the Library from the Workflows page', () => {
    render(
      <WorkspaceContext.Provider
        value={{ customWorkflows: [], customTools: [], fetchCustomWorkflows: vi.fn(), fetchCustomTools: vi.fn() }}
      >
        <WorkflowsPage onOpenEditor={vi.fn()} />
      </WorkspaceContext.Provider>
    );
    expect(screen.getByRole('link', { name: 'Library' }).getAttribute('href')).toBe('#/library');
  });
});
