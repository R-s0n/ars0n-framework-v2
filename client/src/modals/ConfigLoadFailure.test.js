import React from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import AmassEnumConfigModal from './AmassEnumConfigModal';
import ArjunConfigModal from './ArjunConfigModal';
import CloudEnumConfigModal from './CloudEnumConfigModal';
import CrawlerConfigModal from './CrawlerConfigModal';
import DNSxConfigModal from './DNSxConfigModal';
import KatanaCompanyConfigModal from './KatanaCompanyConfigModal';
import NucleiConfigModal from './NucleiConfigModal';
import WAFProbeConfigModal from './WAFProbeConfigModal';
import X8ConfigModal from './X8ConfigModal';

const TARGET = { id: 't1', scope_target: 'example.com' };

// Saving after a failed load would write defaults over what the user stored.
const DIALOGS = [
  ['Katana', '/api/katana-url-config/', (p) => <CrawlerConfigModal {...p} tool="katana" />],
  ['Nuclei', '/api/nuclei-config/', (p) => <NucleiConfigModal {...p} />],
  ['cloud_enum', '/api/cloud-enum-config/', (p) => <CloudEnumConfigModal {...p} />],
  ['Arjun', '/api/arjun-config/', (p) => <ArjunConfigModal {...p} />],
  ['x8', '/api/x8-config/', (p) => <X8ConfigModal {...p} />],
  ['WAF probe', '/api/waf-probe/config/', (p) => <WAFProbeConfigModal {...p} />],
  ['Amass Enum', '/api/amass-enum-config/', (p) => <AmassEnumConfigModal {...p} />],
  ['dnsx', '/api/dnsx-config/', (p) => <DNSxConfigModal {...p} />],
  ['Katana company', '/api/katana-company-config/', (p) => <KatanaCompanyConfigModal {...p} />],
];

const posts = () => global.fetch.mock.calls.filter(([, init]) => init?.method === 'POST');

test.each(DIALOGS)('%s settings cannot be saved after they failed to load', async (_name, path, dialog) => {
  global.fetch = vi.fn(async (input) => {
    const failed = String(input).includes(path);
    const body = String(input).endsWith('/config-schema') ? { registry: [], defaults: {} } : {};
    return { ok: !failed, status: failed ? 500 : 200, json: async () => body, text: async () => '' };
  });
  render(dialog({ show: true, handleClose: () => {}, activeTarget: TARGET }));

  await waitFor(() => expect(screen.getByText(/could not load|failed to load/i)).toBeInTheDocument());
  const save = screen.getByRole('button', { name: /^Save/ });
  expect(save).toBeDisabled();
  fireEvent.click(save);
  expect(posts()).toEqual([]);
});
