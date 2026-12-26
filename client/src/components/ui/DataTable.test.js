import React from 'react';
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup, within } from '@testing-library/react';
import DataTable, { standardRowActions } from './DataTable';
import DetailDrawer from './DetailDrawer';

beforeEach(() => {
  window.sessionStorage.clear();
  window.localStorage.clear();
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('DataTable v2 and DetailDrawer (BUILD-SPEC 3.18 checks 10-16, 23b-23c)', () => {
  test('check 10: header sort cycles asc -> desc -> none, Shift-click adds secondary sort with index badge, empties stay last', () => {
    const rows = [
      { id: '1', host: 'b.example.com', count: 10 },
      { id: '2', host: 'a.example.com', count: null },
      { id: '3', host: 'a.example.com', count: 5 },
    ];
    const columns = [
      { key: 'host', label: 'Host', type: 'host' },
      { key: 'count', label: 'Count', type: 'count' },
    ];

    render(<DataTable columns={columns} rows={rows} rowKey={(r) => r.id} />);

    const countBtn = screen.getByRole('button', { name: 'Count' });
    const countTh = countBtn.closest('th');
    expect(countTh).toHaveAttribute('aria-sort', 'none');

    fireEvent.click(countBtn);
    expect(countTh).toHaveAttribute('aria-sort', 'ascending');
    let bodyRows = document.querySelectorAll('tbody tr');
    // Ascending: 5, 10, null (empty last)
    expect(bodyRows[0].textContent).toContain('5');
    expect(bodyRows[1].textContent).toContain('10');
    expect(bodyRows[2].textContent).toContain('-');

    fireEvent.click(countBtn);
    expect(countTh).toHaveAttribute('aria-sort', 'descending');
    bodyRows = document.querySelectorAll('tbody tr');
    // Descending: 10, 5, null (empty STILL last!)
    expect(bodyRows[0].textContent).toContain('10');
    expect(bodyRows[1].textContent).toContain('5');
    expect(bodyRows[2].textContent).toContain('-');

    fireEvent.click(countBtn);
    expect(countTh).toHaveAttribute('aria-sort', 'none');

    // Shift-click secondary sort
    const hostBtn = screen.getByRole('button', { name: 'Host' });
    fireEvent.click(hostBtn);
    fireEvent.click(countBtn, { shiftKey: true });
    expect(hostBtn.closest('th')).toHaveAttribute('aria-sort', 'ascending');
    expect(countTh).toHaveAttribute('aria-sort', 'ascending');
    expect(within(countTh).getByText('2')).toBeInTheDocument();
  });

  test('check 11: selection header checkbox selects filtered rows only, sets indeterminate, Shift-click selects range, bulk bar shows count', () => {
    const rows = [
      { id: '1', host: 'api.example.com' },
      { id: '2', host: 'app.example.com' },
      { id: '3', host: 'auth.example.com' },
      { id: '4', host: 'cdn.example.com' },
    ];
    render(
      <DataTable
        selectable
        searchable
        noun={{ one: 'subdomain', many: 'subdomains' }}
        columns={[{ key: 'host', label: 'Subdomain', type: 'host' }]}
        rows={rows}
        rowKey={(r) => r.id}
        bulkActions={(sel) => <button type="button">Copy {sel.length}</button>}
      />
    );

    const headerCheck = screen.getByRole('checkbox', { name: 'Select all subdomains shown' });
    const row1 = screen.getByRole('checkbox', { name: 'Select api.example.com' });
    const row3 = screen.getByRole('checkbox', { name: 'Select auth.example.com' });

    fireEvent.click(row1);
    expect(headerCheck.indeterminate).toBe(true);

    // Shift-click range selects rows 1..3
    fireEvent.click(row3, { shiftKey: true });
    expect(screen.getByText('3 selected')).toBeInTheDocument();

    // Filter to cdn only, then header toggle selects only filtered row
    const search = screen.getByRole('searchbox');
    fireEvent.change(search, { target: { value: 'cdn' } });
    expect(screen.getByText(/3 hidden by filters/)).toBeInTheDocument();
    fireEvent.click(headerCheck);
    expect(screen.getByText('4 selected')).toBeInTheDocument();
  });

  test('check 12: virtualization renders < 100 rows for 600 rows and 400 <tr> for 400 rows', () => {
    const cols = [{ key: 'host', label: 'Host', type: 'host' }];
    const rows400 = Array.from({ length: 400 }, (_, i) => ({ id: String(i), host: `h${i}.example.com` }));
    const { rerender } = render(<DataTable columns={cols} rows={rows400} rowKey={(r) => r.id} />);
    expect(document.querySelectorAll('tbody tr').length).toBe(400);

    const rows600 = Array.from({ length: 600 }, (_, i) => ({ id: String(i), host: `h${i}.example.com` }));
    rerender(<DataTable columns={cols} rows={rows600} rowKey={(r) => r.id} />);
    expect(document.querySelectorAll('tbody tr').length).toBe(0);
    const vRows = document.querySelectorAll('[role="row"]');
    expect(vRows.length).toBeGreaterThan(1);
    expect(vRows.length).toBeLessThan(100);
  });

  test('check 13: JSON export contains only filtered rows and visible columns', async () => {
    let capturedBlob = null;
    const origCreate = URL.createObjectURL;
    const origRevoke = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn((blob) => {
      capturedBlob = blob;
      return 'blob:test';
    });
    URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const rows = [
      { id: '1', host: 'api.example.com', ip: '10.0.0.1', extra: 'hidden-val' },
      { id: '2', host: 'cdn.example.com', ip: '10.0.0.2', extra: 'hidden-val2' },
    ];
    const columns = [
      { key: 'host', label: 'Host', type: 'host' },
      { key: 'ip', label: 'IP', type: 'ip' },
      { key: 'extra', label: 'Extra', type: 'text', defaultHidden: true },
    ];

    render(
      <DataTable
        searchable
        exportable
        exportFilename="hosts.csv"
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
      />
    );

    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'api' } });
    fireEvent.click(screen.getByRole('button', { name: 'Export' }));
    fireEvent.click(screen.getByRole('menuitem', { name: 'Export JSON' }));

    expect(capturedBlob).toBeTruthy();
    const text = await capturedBlob.text();
    expect(JSON.parse(text)).toEqual([{ host: 'api.example.com', ip: '10.0.0.1' }]);
    URL.createObjectURL = origCreate;
    URL.revokeObjectURL = origRevoke;
  });

  test('an export names the group of each row when the table asks for it', async () => {
    let blob = null;
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: (b) => { blob = b; return 'blob:x'; }, revokeObjectURL: () => {} }));
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    render(
      <DataTable
        searchable
        exportFilename="params"
        columns={[{ key: 'name', label: 'Parameter' }]}
        rows={[{ id: '1', name: 'q', endpoint: 'GET /one' }, { id: '2', name: 'q', endpoint: 'POST /two' }]}
        rowKey={(r) => r.id}
        groupBy={{
          key: (r) => r.endpoint,
          label: (id) => id,
          exportColumn: { key: 'endpoint', label: 'Endpoint', accessor: (r) => r.endpoint },
        }}
      />
    );
    fireEvent.click(screen.getByRole('button', { name: 'Export' }));
    fireEvent.click(screen.getByRole('menuitem', { name: 'Export JSON' }));
    expect(JSON.parse(await blob.text())).toEqual([
      { endpoint: 'GET /one', name: 'q' },
      { endpoint: 'POST /two', name: 'q' },
    ]);
    vi.unstubAllGlobals();
  });

  test('check 14: persistence restores query and hidden columns across unmount and remount', () => {
    const rows = [
      { id: '1', host: 'api.example.com', ip: '10.0.0.1', port: 443, proto: 'https' },
      { id: '2', host: 'cdn.example.com', ip: '10.0.0.2', port: 80, proto: 'http' },
    ];
    const columns = [
      { key: 'host', label: 'Host', type: 'host' },
      { key: 'ip', label: 'IP', type: 'ip' },
      { key: 'port', label: 'Port', type: 'port' },
      { key: 'proto', label: 'Protocol', type: 'text' },
    ];

    const { unmount } = render(
      <DataTable
        tableId="persist-test"
        searchable
        columnsMenu
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
      />
    );

    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'api' } });
    fireEvent.click(screen.getByRole('button', { name: 'Choose columns' }));
    fireEvent.click(screen.getByRole('menuitemcheckbox', { name: 'Port' }));
    expect(screen.queryByRole('button', { name: 'Port' })).toBeNull();
    unmount();

    render(
      <DataTable
        tableId="persist-test"
        searchable
        columnsMenu
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
      />
    );
    expect(screen.getByRole('searchbox')).toHaveValue('api');
    expect(screen.getByText('api.example.com')).toBeInTheDocument();
    expect(screen.queryByText('cdn.example.com')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Port' })).toBeNull();
  });

  test('check 15: loading state renders 5 skeletons and status line; filtered empty offers Clear filters', () => {
    const columns = [{ key: 'host', label: 'Subdomain', type: 'host' }];
    const { rerender } = render(
      <DataTable
        status="loading"
        noun={{ one: 'subdomain', many: 'subdomains' }}
        columns={columns}
        rows={[]}
      />
    );
    expect(document.querySelectorAll('.af-table-skel-row').length).toBe(5);
    expect(screen.getByText('Loading subdomains\u2026')).toBeInTheDocument();

    rerender(
      <DataTable
        searchable
        noun={{ one: 'subdomain', many: 'subdomains' }}
        columns={columns}
        rows={[{ id: '1', host: 'api.example.com' }]}
        rowKey={(r) => r.id}
      />
    );
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'nomatch' } });
    expect(screen.getByText('No rows match these filters')).toBeInTheDocument();
    const clearButtons = screen.getAllByRole('button', { name: 'Clear filters' });
    fireEvent.click(clearButtons[clearButtons.length - 1]);
    expect(screen.getByText('api.example.com')).toBeInTheDocument();
  });

  test('check 16: row kebab accessible name and InlineConfirm before destructive action', () => {
    const onDelete = vi.fn();
    const rows = [{ id: '1', host: 'api.example.com' }];
    render(
      <DataTable
        columns={[{ key: 'host', label: 'Domain', type: 'host' }]}
        rows={rows}
        rowKey={(r) => r.id}
        rowActions={standardRowActions({
          copy: (r) => r.host,
          onDelete,
          deleteConfirm: (r) => ({
            title: `Delete ${r.host}?`,
            body: "This can't be undone.",
            confirmLabel: 'Delete domain',
          }),
        })}
      />
    );

    const kebab = screen.getByRole('button', { name: 'Actions for api.example.com' });
    fireEvent.click(kebab);
    fireEvent.click(screen.getByRole('menuitem', { name: 'Delete' }));

    expect(onDelete).not.toHaveBeenCalled();
    expect(screen.getByText('Delete api.example.com?')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Delete domain' }));
    expect(onDelete).toHaveBeenCalledWith(rows[0]);
  });

  test('check 23b: default column cap of 5 hides remaining 3 columns in Columns menu', () => {
    const columns = Array.from({ length: 8 }, (_, i) => ({
      key: `c${i}`,
      label: `Col ${i + 1}`,
      type: 'text',
    }));
    const rows = [
      Object.fromEntries([['id', '1'], ...columns.map((c) => [c.key, `val-${c.key}`])]),
    ];

    render(<DataTable columns={columns} rows={rows} rowKey={(r) => r.id} />);
    expect(document.querySelectorAll('thead th').length).toBe(5);

    fireEvent.click(screen.getByRole('button', { name: 'Choose columns' }));
    expect(screen.getByText('Columns \u00b7 5 of 8 shown')).toBeInTheDocument();
    const c6 = screen.getByRole('menuitemcheckbox', { name: 'Col 6' });
    expect(c6).toHaveAttribute('aria-checked', 'false');
    fireEvent.click(c6);
    expect(document.querySelectorAll('thead th').length).toBe(6);
  });

  test('check 23c: DetailDrawer caps facts at 6, collapses All fields, renders http-response as text, blocks remote img', () => {
    const facts = Array.from({ length: 8 }, (_, i) => ({
      label: `Fact ${i + 1}`,
      value: `Value ${i + 1}`,
    }));
    const allFields = Array.from({ length: 12 }, (_, i) => ({
      label: `field_${i}`,
      value: `raw_${i}`,
    }));

    const { container } = render(
      <DetailDrawer
        open
        onClose={() => {}}
        title="XSS finding"
        facts={facts}
        sections={[
          {
            key: 'resp',
            type: 'http-response',
            title: 'Response, first lines',
            content: 'HTTP/1.1 200 OK\n\n<script>alert(1)</script>',
          },
          {
            key: 'img-remote',
            type: 'image',
            title: 'Untrusted screenshot',
            content: { src: 'https://evil.example/track.png', alt: 'Remote shot' },
          },
        ]}
        allFields={allFields}
      />
    );

    expect(screen.getByText('Fact 6')).toBeInTheDocument();
    expect(screen.queryByText('Fact 7')).toBeNull();

    // <script> rendered as text, never an element
    expect(container.querySelector('script')).toBeNull();
    expect(screen.getByText(/<script>alert\(1\)<\/script>/)).toBeInTheDocument();

    // Remote image blocked from <img> and shown as link with host
    expect(container.querySelector('img')).toBeNull();
    const link = screen.getByRole('link', { name: /Remote shot \(evil\.example\)/ });
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');

    // All fields collapsed by default
    const toggle = screen.getByRole('button', { name: 'All fields 12' });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByText('field_0')).toBeNull();
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText('field_0')).toBeInTheDocument();
  });

  const hostColumns = [{ key: 'host', label: 'Host', type: 'host' }];
  const groupedRows = [
    { id: '1', host: 'b.example.com', kind: 'web' },
    { id: '2', host: 'a.example.com', kind: 'web' },
    { id: '3', host: 'dev.example.com', kind: 'dev' },
  ];
  const stubClipboard = () => {
    const writeText = vi.fn(async () => {});
    vi.stubGlobal('navigator', { ...window.navigator, clipboard: { writeText } });
    return writeText;
  };

  test('an accessor turns on Copy and a file name turns on Export, unless the prop is false', async () => {
    const props = { columns: hostColumns, rows: groupedRows, rowKey: (r) => r.id };
    const { rerender } = render(<DataTable {...props} searchable />);
    expect(screen.queryByRole('button', { name: /^Copy/ })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Export' })).toBeNull();

    const names = { copyAccessor: (r) => r.host, exportFilename: 'hosts' };
    rerender(<DataTable {...props} {...names} searchable copyable={false} exportable={false} />);
    expect(screen.queryByRole('button', { name: /^Copy/ })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Export' })).toBeNull();

    rerender(<DataTable {...props} {...names} searchable initialSort={{ key: 'host', dir: 'asc' }} />);
    expect(screen.getByRole('button', { name: 'Export' })).toBeInTheDocument();

    const writeText = stubClipboard();
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: '-dev' } });
    fireEvent.click(screen.getByRole('button', { name: 'Copy 2' }));
    expect(writeText.mock.calls[0][0].split('\n').sort()).toEqual(['a.example.com', 'b.example.com']);
    expect(await screen.findByRole('button', { name: 'Copied 2' })).toBeInTheDocument();
  });

  test('collapsing every group keeps the group headers, and Copy still takes all filtered rows', async () => {
    const table = (
      <DataTable
        tableId="groups-test"
        columns={hostColumns}
        rows={groupedRows}
        rowKey={(r) => r.id}
        groupBy={{ key: (r) => r.kind }}
        copyAccessor={(r) => r.host}
      />
    );
    const { unmount } = render(table);
    for (const toggle of document.querySelectorAll('.af-group-toggle')) fireEvent.click(toggle);

    expect(screen.queryByText('No rows match these filters')).toBeNull();
    expect(screen.queryByText('a.example.com')).toBeNull();
    expect(document.querySelectorAll('.af-group-toggle').length).toBe(2);
    const writeText = stubClipboard();
    fireEvent.click(screen.getByRole('button', { name: 'Copy 3' }));
    expect(writeText).toHaveBeenCalledWith('dev.example.com\nb.example.com\na.example.com');
    expect(await screen.findByRole('button', { name: 'Copied 3' })).toBeInTheDocument();
    unmount();

    // The collapsed state is kept for the session, so a second visit must still offer the headers.
    render(table);
    fireEvent.click(document.querySelectorAll('.af-group-toggle')[1]);
    expect(screen.getByText('a.example.com')).toBeInTheDocument();
  });

  test('extraActions as a function gets the rows the filter box leaves', () => {
    const onSend = vi.fn();
    render(
      <DataTable
        searchable
        columns={hostColumns}
        rows={groupedRows}
        rowKey={(r) => r.id}
        extraActions={(shown) => (
          <button type="button" onClick={() => onSend(shown.map((r) => r.host))}>Send</button>
        )}
      />
    );
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'dev' } });
    fireEvent.click(screen.getByRole('button', { name: 'Send' }));
    expect(onSend).toHaveBeenCalledWith(['dev.example.com']);
  });
});
