import React from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import ImportModal from './ImportModal';
import { clearCSRFToken, setCSRFToken } from '../utils/authClient';

const realXHR = window.XMLHttpRequest;

afterEach(() => {
  window.XMLHttpRequest = realXHR;
  clearCSRFToken();
});

test('the file upload carries the CSRF token, which only the patched fetch adds by itself', async () => {
  const sent = [];
  window.XMLHttpRequest = class {
    constructor() {
      this.upload = {};
      this.headers = {};
    }

    open(method, url) {
      this.method = method;
      this.url = url;
    }

    setRequestHeader(name, value) {
      this.headers[name] = value;
    }

    send(body) {
      sent.push({ method: this.method, url: this.url, headers: this.headers, body });
      this.status = 200;
      this.responseText = JSON.stringify({ imported_scope_targets: 2, imported_tables: 3, total_records: 9 });
      this.onload();
    }
  };
  setCSRFToken('csrf-test-value');

  render(<ImportModal show handleClose={() => {}} />);
  const file = new File(['x'], 'backup.rs0n');
  fireEvent.change(document.querySelector('input[type="file"]'), { target: { files: [file] } });
  fireEvent.click(screen.getByRole('button', { name: 'Import database' }));

  await waitFor(() => expect(screen.getByText('Import complete.')).toBeInTheDocument());
  expect(sent).toHaveLength(1);
  expect(sent[0].method).toBe('POST');
  // nginx strips the first /api, the route itself is /api/database-import.
  expect(sent[0].url).toBe('/api/api/database-import');
  expect(sent[0].headers['X-CSRF-Token']).toBe('csrf-test-value');
  expect(sent[0].body.get('file').name).toBe('backup.rs0n');
});
