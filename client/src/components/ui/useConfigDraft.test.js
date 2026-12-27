import { act, renderHook, waitFor } from '@testing-library/react';
import { useConfigDraft } from './useConfigDraft';

async function openDraft(save, values = { cfg: { a: 1, b: { x: 1, y: 2 } } }) {
  const view = renderHook(() => useConfigDraft({ show: true, load: async () => ({ values }), save }));
  await waitFor(() => expect(view.result.current.values).toEqual(values));
  return view;
}

test('a save adopts the document the server stored, so the form ends clean', async () => {
  const { result } = await openDraft(async () => ({ ok: true, values: { cfg: { a: 5 } }, notice: 'Saved.' }));
  act(() => result.current.setValue('cfg', { a: 9 }));
  expect(result.current.dirty).toBe(true);
  await act(async () => { await result.current.save(); });
  expect(result.current.values.cfg).toEqual({ a: 5 });
  expect(result.current.dirty).toBe(false);
  expect(result.current.saveNotice).toBe('Saved.');
});

test('typing while a save is in flight is kept and still counts as unsaved', async () => {
  let finish;
  const { result } = await openDraft(() => new Promise((resolve) => { finish = resolve; }));
  act(() => result.current.setValue('cfg', { a: 2 }));
  let pending;
  act(() => { pending = result.current.save(); });
  act(() => result.current.setValue('cfg', { a: 3 }));
  await act(async () => { finish({ ok: true }); await pending; });
  expect(result.current.values.cfg).toEqual({ a: 3 });
  expect(result.current.dirty).toBe(true);
});

test('the same nested document in another key order is not an edit', async () => {
  const { result } = await openDraft(async () => true);
  act(() => result.current.setValue('cfg', { b: { y: 2, x: 1 }, a: 1 }));
  expect(result.current.dirty).toBe(false);
});
