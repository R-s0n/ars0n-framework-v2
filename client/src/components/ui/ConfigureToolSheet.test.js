import React, { useState } from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import ConfigureToolSheet from './ConfigureToolSheet';
import { useConfigDraft } from './useConfigDraft';

function Harness({
  onHide = () => {},
  tabs = null,
  saveFn = async () => ({ ok: true }),
  loadFn = async () => ({
    values: { rate: 10 },
    defaults: { rate: 10 },
    selection: new Set(['a']),
  }),
  validateFn = null,
  initialFieldTab = { rate: 'options' },
}) {
  const draft = useConfigDraft({
    show: true,
    load: loadFn,
    save: saveFn,
    validate: validateFn,
    fieldTab: initialFieldTab,
    selectionTab: 'targets',
  });

  const resolvedTabs = tabs || [
    {
      key: 'what-runs',
      kind: 'what-runs',
      label: 'What runs',
      render: () => <div>Command preview</div>,
    },
    {
      key: 'options',
      kind: 'options',
      label: 'Options',
      render: () => (
        <input
          aria-label="Rate"
          value={draft.values.rate ?? ''}
          onChange={(e) => draft.setValue('rate', Number(e.target.value))}
        />
      ),
    },
    {
      key: 'exclusions',
      kind: 'exclusions',
      label: 'Exclusions',
      render: () => <div>Exclusion pane</div>,
    },
    {
      key: 'targets',
      kind: 'targets',
      label: 'Targets',
      count: draft.selection.size,
      render: () => (
        <button
          type="button"
          onClick={() => draft.setSelection(new Set(['a', 'b']))}
        >
          Pick two
        </button>
      ),
    },
  ];

  return (
    <ConfigureToolSheet
      show
      onHide={onHide}
      title="Configure Sample"
      lead="example.com · Sample section"
      tabs={resolvedTabs}
      draft={draft}
    />
  );
}

test('sorts tabs into fixed A4 order regardless of input order', async () => {
  render(<Harness />);
  await waitFor(() => expect(screen.getByRole('tab', { name: /Targets/ })).toBeInTheDocument());
  const tabLabels = screen.getAllByRole('tab').map((t) => t.textContent.trim());
  expect(tabLabels[0]).toMatch(/^Targets/);
  expect(tabLabels[1]).toBe('Exclusions');
  expect(tabLabels[2]).toBe('Options');
  expect(tabLabels[3]).toBe('What runs');
});

test('folds three or more list tabs into one Lists tab with a Change picker', async () => {
  const listTabs = [
    { key: 'wl', kind: 'list', label: 'Wordlist', selectedSummary: 'default.txt', render: () => <div>Wordlist editor</div> },
    { key: 'res', kind: 'list', label: 'Resolvers', selectedSummary: 'resolvers.txt', render: () => <div>Resolvers editor</div> },
    { key: 'tr', kind: 'list', label: 'Trusted resolvers', selectedSummary: 'trusted.txt', render: () => <div>Trusted editor</div> },
    { key: 'options', kind: 'options', label: 'Options', render: () => <div>Options body</div> },
  ];
  render(<Harness tabs={listTabs} />);
  await waitFor(() => expect(screen.getByRole('tab', { name: /Lists\s*3/ })).toBeInTheDocument());
  expect(screen.queryByRole('tab', { name: /Wordlist/ })).toBeNull();
  expect(screen.getByText('default.txt')).toBeInTheDocument();

  const changeButtons = screen.getAllByRole('button', { name: 'Change' });
  fireEvent.click(changeButtons[0]);
  expect(screen.getByText('Wordlist editor')).toBeInTheDocument();

  fireEvent.click(screen.getByRole('button', { name: /Back to lists/ }));
  expect(screen.getByText('resolvers.txt')).toBeInTheDocument();
});

test('shows dirty dot on changed tab, Reset to defaults inline confirm, and stays open on Save', async () => {
  const saveCalls = [];
  const onHide = vi.fn();
  render(
    <Harness
      onHide={onHide}
      saveFn={async (next) => {
        saveCalls.push(next);
        return { ok: true };
      }}
    />
  );

  await waitFor(() => expect(screen.getByRole('button', { name: 'Pick two' })).toBeInTheDocument());
  fireEvent.click(screen.getByRole('button', { name: 'Pick two' }));

  expect(screen.getByText(/Unsaved changes/)).toBeInTheDocument();
  expect(screen.getByRole('tab', { name: /Targets.*has unsaved changes/ })).toBeInTheDocument();

  // Reset to defaults opens inline confirm rather than mutating immediately
  fireEvent.click(screen.getByRole('button', { name: 'Reset to defaults' }));
  expect(screen.getByText(/Reset all options to their defaults/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

  // Save flushes draft, shows 3s success notice, keeps sheet open
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() =>
    expect(screen.getByText(/Saved\. The next scan uses these settings\./)).toBeInTheDocument()
  );
  expect(saveCalls).toHaveLength(1);
  expect([...saveCalls[0].selection]).toEqual(['a', 'b']);
  expect(onHide).not.toHaveBeenCalled();
});

test('unsaved guard intercepts Cancel when dirty and offers Save and close / Discard / Keep editing', async () => {
  const onHide = vi.fn();
  render(<Harness onHide={onHide} />);
  await waitFor(() => expect(screen.getByRole('button', { name: 'Pick two' })).toBeInTheDocument());
  fireEvent.click(screen.getByRole('button', { name: 'Pick two' }));

  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  await waitFor(() =>
    expect(screen.getByRole('button', { name: 'Discard changes' })).toBeInTheDocument()
  );
  expect(screen.getByRole('button', { name: 'Save and close' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Keep editing' })).toBeInTheDocument();
  expect(onHide).not.toHaveBeenCalled();

  fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
  expect(onHide).toHaveBeenCalledTimes(1);
});

test('selection saves before settings in two-step saves and preserves baseline on partial failure', async () => {
  const order = [];
  function TwoStep() {
    const [selSaved, setSelSaved] = useState(false);
    const draft = useConfigDraft({
      show: true,
      load: async () => ({ values: { rate: 10 }, defaults: { rate: 10 }, selection: new Set(['a']) }),
      save: async () => {
        order.push('selection');
        setSelSaved(true);
        order.push('settings');
        return { ok: false, selectionSaved: true, error: 'Targets saved. Settings were refused.' };
      },
    });
    return (
      <ConfigureToolSheet
        show
        onHide={() => {}}
        title="Configure TwoStep"
        tabs={[
          {
            key: 'targets',
            kind: 'targets',
            label: 'Targets',
            render: () => (
              <div>
                <button type="button" onClick={() => draft.setSelection(new Set(['a', 'b']))}>
                  Add b
                </button>
                {selSaved && <span>sel-saved</span>}
              </div>
            ),
          },
          {
            key: 'options',
            kind: 'options',
            label: 'Options',
            render: () => (
              <button type="button" onClick={() => draft.setValue('rate', 999)}>
                Bad rate
              </button>
            ),
          },
        ]}
        draft={draft}
      />
    );
  }

  render(<TwoStep />);
  await waitFor(() => expect(screen.getByRole('button', { name: 'Add b' })).toBeInTheDocument());
  fireEvent.click(screen.getByRole('button', { name: 'Add b' }));
  fireEvent.click(screen.getByRole('tab', { name: 'Options' }));
  fireEvent.click(screen.getByRole('button', { name: 'Bad rate' }));
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));

  await waitFor(() =>
    expect(screen.getByText(/Targets saved\. Settings were refused\./)).toBeInTheDocument()
  );
  expect(order).toEqual(['selection', 'settings']);
  // Targets tab is no longer dirty after selection baseline updated; Options tab stays dirty
  expect(screen.getByRole('tab', { name: /Targets/ }).textContent).not.toMatch(/has unsaved changes/);
  expect(screen.getByRole('tab', { name: /Options/ }).textContent).toMatch(/has unsaved changes/);
});

test('nothing can be saved or reset after the load failed, until a retry succeeds', async () => {
  const saveFn = vi.fn(async () => ({ ok: true }));
  const loadFn = vi.fn(async () => ({ values: { rate: 10 }, defaults: { rate: 10 } }))
    .mockRejectedValueOnce(new Error('Failed to load configuration.'));
  render(<Harness saveFn={saveFn} loadFn={loadFn} />);

  await waitFor(() => expect(screen.getByText('Failed to load configuration.')).toBeInTheDocument());
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  expect(screen.getByRole('button', { name: 'Reset to defaults' })).toBeDisabled();
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));
  expect(saveFn).not.toHaveBeenCalled();

  fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
  await waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled());
});
