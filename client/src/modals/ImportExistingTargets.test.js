import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import ConfigUploadModal from './ConfigUploadModal';

test('a target that is already in the list is not reported as a failed import', async () => {
  global.fetch = vi.fn(async (url, options) => {
    const known = JSON.parse(options.body).scope_target === '*.known.example';
    return known
      ? { ok: false, status: 409, text: async () => '*.known.example is already in your target list.' }
      : { ok: true, status: 201, text: async () => '' };
  });
  render(<ConfigUploadModal show handleClose={() => {}} initialFileType="csv" />);
  const content = 'identifier,asset_type,eligible_for_submission\n*.known.example,WILDCARD,true\n*.new.example,WILDCARD,true\n';
  const file = new File([content], 'scope.csv', { type: 'text/csv' });
  file.text = async () => content;
  fireEvent.change(document.querySelector('input[type="file"]'), { target: { files: [file] } });
  fireEvent.click(screen.getByRole('button', { name: 'Parse and review' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Import 2 targets' }));

  await waitFor(() => expect(document.body.textContent).toContain('Imported 1 of 2 targets. 1 was already in your target list.'));
  expect(document.body.textContent).not.toContain('*.known.example is already');
});
