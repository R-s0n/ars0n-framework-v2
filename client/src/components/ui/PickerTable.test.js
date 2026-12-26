import React, { useState } from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import PickerTable from './PickerTable';

const ROWS = [
  { id: 'v1', name: 'alpha', scanned: true },
  { id: 'v2', name: 'beta', scanned: true },
  { id: 'v3', name: 'gamma', scanned: false },
];

let current;
function Harness({ rows = ROWS, initial, ...props }) {
  const [selection, setSelection] = useState(() => new Set(initial));
  current = selection;
  return (
    <PickerTable
      noun={{ one: 'vector', many: 'vectors' }}
      rows={rows}
      columns={[{ key: 'name', label: 'Name', accessor: (r) => r.name }]}
      selection={selection}
      onSelectionChange={setSelection}
      {...props}
    />
  );
}

const pick = (name) => {
  fireEvent.click(screen.getByRole('button', { name: 'Select' }));
  fireEvent.click(screen.getByRole('menuitem', { name }));
};
const keys = () => [...current].sort();

test('Select all adds the rows of a filtered list and keeps the selected keys it does not show', () => {
  render(<Harness rows={[ROWS[2]]} initial={['v1', 'v2']} />);
  pick('Select all 1');
  expect(keys()).toEqual(['v1', 'v2', 'v3']);
});

test('Select none clears what is shown and keeps the hidden keys, which have their own item', () => {
  render(<Harness rows={[ROWS[2]]} initial={['v1', 'v2', 'v3']} />);
  pick('Select none');
  expect(keys()).toEqual(['v1', 'v2']);
  pick('Deselect the 2 not shown');
  expect(keys()).toEqual([]);
});

test('without a filter Select none empties the selection', () => {
  render(<Harness initial={['v1', 'v2', 'v3']} />);
  pick('Select none');
  expect(keys()).toEqual([]);
});

test('with a search, Select filtered adds to the selection and Select none leaves the hidden rows alone', () => {
  render(<Harness initial={['v1']} />);
  fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'gamma' } });
  pick('Select the 1 filtered');
  expect(keys()).toEqual(['v1', 'v3']);
  pick('Select none');
  expect(keys()).toEqual(['v1']);
});

test('Select not yet scanned swaps the shown rows and keeps keys that are not listed', () => {
  render(<Harness initial={['v1', 'other']} scannedKey={(r) => r.scanned} />);
  pick('Select not yet scanned (1)');
  expect(keys()).toEqual(['other', 'v3']);
});
