import React from 'react';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { expect, test, vi } from 'vitest';
import { useHashRoute } from '../shell/useHashRoute';
import WorkflowEditorPage from './WorkflowEditorPage';
import { WorkspaceContext } from './WorkspaceContext';
import { buildDefaultStepsFromBase } from './sections/customWorkflow';

const ID = '0a11ce00-e8ca-41ac-9da3-000000000001';
const workflow = (name) => ({ id: ID, name, base: 'wildcard', can_edit: true, steps: buildDefaultStepsFromBase('wildcard') });

const go = async (hash) => {
  window.location.hash = hash;
  await act(() => new Promise((resolve) => { setTimeout(resolve, 0); }));
};

function App({ start }) {
  const { route } = useHashRoute();
  const [customWorkflows, setCustomWorkflows] = React.useState(start);
  const fetchCustomWorkflows = async () => setCustomWorkflows((await (await fetch('/api/workflows')).json()));
  return (
    <WorkspaceContext.Provider value={{ customWorkflows, fetchCustomWorkflows }}>
      <button type="button" onClick={fetchCustomWorkflows}>Load</button>
      {route.view === 'workflows' ? <WorkflowEditorPage workflowId={ID} initialView="list" /> : <p>Page {route.view}</p>}
    </WorkspaceContext.Provider>
  );
}

let stored;
beforeEach(async () => {
  stored = [workflow('My copy')];
  global.fetch = vi.fn(async (url, init) => {
    if (init?.method === 'PUT') stored = [{ ...stored[0], ...JSON.parse(init.body) }];
    return { ok: true, status: 200, json: async () => stored, text: async () => '' };
  });
  await go(`#/workflows/${ID}`);
});

const steps = () => screen.getAllByRole('switch');

test('leaving the editor asks before changed steps are lost', async () => {
  render(<App start={stored} />);
  fireEvent.click(steps()[1]);
  await go('#/docs');
  expect(screen.getByText('Save your changes to this workflow?')).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Save and leave' }));
  expect(await screen.findByText('Page docs')).toBeInTheDocument();
  expect(stored[0].steps).toHaveLength(buildDefaultStepsFromBase('wildcard').length - 1);
});

test('an editor nobody changed is left at once', async () => {
  render(<App start={stored} />);
  await go('#/docs');
  expect(screen.getByText('Page docs')).toBeInTheDocument();
});

test('the editor opens when the workflows arrive after the page', async () => {
  render(<App start={[]} />);
  expect(screen.getByText('Workflow not found')).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Load' }));
  await waitFor(() => expect(screen.getByRole('heading', { name: 'My copy' })).toBeInTheDocument());
});
