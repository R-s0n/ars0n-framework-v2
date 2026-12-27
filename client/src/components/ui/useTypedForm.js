import { useCallback, useState } from 'react';
import { stableSerialize } from './useConfigDraft';

/**
 * A form's value that knows whether somebody typed in it. `setValue` is for typing. `load` is for a value
 * that came from the server, was just saved, or is an empty form: nothing is lost when that goes away.
 * `revert` goes back to it.
 *
 * const [form, setForm, { dirty, load, revert }] = useTypedForm(EMPTY_FORM);
 */
export default function useTypedForm(initial) {
  const [state, setState] = useState(() => ({ value: initial, clean: initial }));

  const setValue = useCallback((next) => {
    setState((prev) => ({ ...prev, value: typeof next === 'function' ? next(prev.value) : next }));
  }, []);

  const load = useCallback((next) => {
    setState((prev) => {
      const value = typeof next === 'function' ? next(prev.value) : next;
      return { value, clean: value };
    });
  }, []);

  const revert = useCallback(() => setState((prev) => ({ ...prev, value: prev.clean })), []);

  const dirty = state.value !== state.clean && stableSerialize(state.value) !== stableSerialize(state.clean);
  return [state.value, setValue, { dirty, load, revert }];
}
