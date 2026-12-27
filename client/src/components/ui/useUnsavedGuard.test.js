import React from 'react';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { useHashRoute } from '../../shell/useHashRoute';
import AppModal from './AppModal';
import useTypedForm from './useTypedForm';
import useUnsavedGuard from './useUnsavedGuard';

const go = async (hash) => {
  window.location.hash = hash;
  await act(() => new Promise((resolve) => { setTimeout(resolve, 0); }));
};
const question = () => screen.queryByRole('region', { name: /Save your changes|Discard what you typed/ });
const press = (name) => fireEvent.click(screen.getByRole('button', { name }));
const mayUnload = () => window.dispatchEvent(new Event('beforeunload', { cancelable: true }));

function Editor({ save }) {
  const [name, setName, { dirty, load }] = useTypedForm('saved');
  const guard = useUnsavedGuard({ dirty, saveLabel: 'Save and leave', onSave: async () => {
    if (!await save(name)) return false;
    load(name);
    return true;
  } });
  return <>{guard.node}<input aria-label="Name" value={name} onChange={(e) => setName(e.target.value)} /></>;
}

function App({ save }) {
  const { route } = useHashRoute();
  return route.view === 'tools' ? <Editor save={save} /> : <p>Page {route.view}</p>;
}

const type = (text) => fireEvent.change(screen.getByLabelText('Name'), { target: { value: text } });

beforeEach(() => go('#/tools'));
afterEach(() => go('#/'));

test('a page with nothing typed is left without a question', async () => {
  render(<App />);
  type('other');
  type('saved');
  expect(mayUnload()).toBe(true);
  await go('#/activity');
  expect(screen.getByText('Page activity')).toBeInTheDocument();
});

test('leaving a page with typed work asks first', async () => {
  render(<App />);
  type('typed');
  expect(mayUnload()).toBe(false);
  await go('#/activity');
  expect(question()).toBeInTheDocument();
  expect(screen.getByLabelText('Name')).toHaveValue('typed');

  press('Keep editing');
  expect(window.location.hash).toBe('#/tools');
  expect(question()).toBeNull();
  expect(screen.getByLabelText('Name')).toHaveValue('typed');

  await go('#/activity');
  press('Discard changes');
  expect(screen.getByText('Page activity')).toBeInTheDocument();
  expect(window.location.hash).toBe('#/activity');
  expect(mayUnload()).toBe(true);
});

test('saving goes on to the page that was asked for, a failed save stays', async () => {
  const save = vi.fn().mockResolvedValueOnce(false).mockResolvedValue(true);
  render(<App save={save} />);
  type('typed');
  await go('#/activity');
  press('Save and leave');
  await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
  await waitFor(() => expect(screen.getByRole('button', { name: 'Save and leave' })).toBeEnabled());
  expect(screen.getByLabelText('Name')).toHaveValue('typed');

  press('Save and leave');
  expect(await screen.findByText('Page activity')).toBeInTheDocument();
  expect(window.location.hash).toBe('#/activity');
});

test('a window with typed work is asked about too, and closes when the page changes', async () => {
  const onHide = vi.fn();
  function Page() {
    const { route } = useHashRoute();
    return <><p>Page {route.view}</p><AppModal show dirty onHide={onHide} title="Add a thing" /></>;
  }
  render(<Page />);
  await go('#/activity');
  expect(screen.getByText('Page tools')).toBeInTheDocument();
  expect(question()).toHaveTextContent('Discard what you typed?');
  press('Discard');
  expect(onHide).toHaveBeenCalledTimes(1);
  expect(screen.getByText('Page activity')).toBeInTheDocument();
});
