import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import ToolsPage from './ToolsPage';

const SETTINGS = { burp_proxy_ip: '192.0.2.10', burp_proxy_port: 9090, other: 'kept' };

let calls;
let answers;
const json = (body, status = 200) => new Response(JSON.stringify(body), { status });

beforeEach(() => {
  calls = [];
  answers = {};
  global.fetch = vi.fn(async (url, init) => {
    const body = init?.body ? JSON.parse(init.body) : null;
    calls.push({ url: String(url), body });
    if (String(url) === '/api/user/settings') return json(init ? {} : SETTINGS);
    const answer = answers[String(url)];
    return answer ? answer(body) : json({ attempted: 1, succeeded: 1, failed: 0 });
  });
});

const sent = (url) => calls.filter((c) => c.url === url && c.body).map((c) => c.body);
const populate = () => {
  const [button] = screen.getAllByRole('button', { name: 'Populate Burp' });
  return act(async () => { fireEvent.click(button); });
};

describe('URL populator', () => {
  const open = async (text) => {
    render(<ToolsPage initialUrls={text} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Verify list' }));
  };

  test('URLs go out as they were typed, and the protocol is only for the rest', async () => {
    await open('http://plain.example.test:8080/a\nhttps://b.example.test/x?ids=1,2\nc_d.example.test');
    await populate();
    expect(sent('/api/burpsuite/populate')).toEqual([
      { urls: ['http://plain.example.test:8080/a'] },
      { urls: ['https://b.example.test/x?ids=1,2'] },
      { urls: ['https://c_d.example.test'] },
    ]);
    expect(screen.getByText('Sent 3 URLs through Burp Suite.')).toBeInTheDocument();
  });

  test('a run with failures is not green and gives the reason', async () => {
    await open('a.example.test\nb.example.test');
    answers['/api/burpsuite/populate'] = ({ urls }) => (urls[0].includes('a.')
      ? json({ attempted: 1, succeeded: 1, failed: 0 })
      : json({ status: 'error', error: 'all failed', result: { attempted: 1, succeeded: 0, failed: 1, errors: ['b: answered 502'] } }, 502));
    await populate();
    const message = screen.getByText(/Sent 1 of 2 URLs through Burp Suite, 1 failed\. b: answered 502/);
    expect(message.closest('.af-callout')).toHaveClass('af-callout--warning');
  });

  test('changed proxy fields are saved before anything is sent', async () => {
    await open('a.example.test');
    expect(screen.getByLabelText('Proxy IP address')).toHaveValue('192.0.2.10');
    fireEvent.change(screen.getByLabelText('Proxy port'), { target: { value: '8081' } });
    await populate();
    expect(sent('/api/user/settings')).toEqual([{ ...SETTINGS, burp_proxy_port: 8081 }]);
    expect(calls.findIndex((c) => c.url === '/api/user/settings' && c.body))
      .toBeLessThan(calls.findIndex((c) => c.url === '/api/burpsuite/populate'));

    // The other tool uses the same proxy.
    fireEvent.click(screen.getByRole('button', { name: 'API populator' }));
    expect(screen.getByLabelText('Proxy port')).toHaveValue(8081);
  });
});

describe('API populator', () => {
  const SPEC = {
    swagger: '2.0',
    basePath: '/v2',
    paths: {
      '/pet': {
        get: { summary: 'List pets' },
        post: { parameters: [{ in: 'body', name: 'body', schema: { type: 'object', required: ['name'], properties: { name: { type: 'string' } } } }] },
        put: {}, patch: {}, delete: {},
      },
    },
  };
  const open = async (spec = SPEC) => {
    render(<ToolsPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'API populator' }));
    const file = new File([JSON.stringify(spec)], 'api.json');
    await act(async () => {
      fireEvent.change(screen.getByLabelText('OpenAPI or Swagger file (JSON or YAML)'), { target: { files: [file] } });
    });
    await screen.findByText('List pets');
  };
  const requests = () => sent('/api/api-populator/process');

  test('PUT, PATCH and DELETE are only sent when a person selects them', async () => {
    await open();
    const checked = Object.fromEntries(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']
      .map((m) => [m, screen.getByRole('checkbox', { name: `Select ${m} /pet` }).checked]));
    expect(checked).toEqual({ GET: true, POST: true, PUT: false, PATCH: false, DELETE: false });

    // The file names no host, so nothing can be sent yet.
    await populate();
    expect(screen.getByText(/Type the address of the API first/)).toBeInTheDocument();
    expect(requests()).toEqual([]);

    fireEvent.change(screen.getByLabelText('Address of the API'), { target: { value: 'https://pets.example.test' } });
    expect(screen.getAllByText('https://pets.example.test/v2/pet')).toHaveLength(5);
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select DELETE /pet' }));
    await populate();

    // POST needs a value that the file does not give.
    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText(/^name/), { target: { value: 'Rex' } });
    await act(async () => { fireEvent.click(within(dialog).getByRole('button', { name: 'Populate Burp' })); });
    await waitFor(() => expect(requests()).toHaveLength(3));
    expect(requests()).toEqual([
      { method: 'GET', url: 'https://pets.example.test/v2/pet', headers: {}, body: '' },
      { method: 'POST', url: 'https://pets.example.test/v2/pet', headers: { 'Content-Type': 'application/json' }, body: '{"name":"Rex"}' },
      { method: 'DELETE', url: 'https://pets.example.test/v2/pet', headers: {}, body: '' },
    ]);
    expect(await screen.findByText('Sent 3 requests through Burp Suite.')).toBeInTheDocument();
  });

  test('an error page from the proxy is shown as a failure of that endpoint', async () => {
    await open({ ...SPEC, host: 'pets.example.test', paths: { '/pet': { get: SPEC.paths['/pet'].get } } });
    answers['/api/api-populator/process'] = () => json({ error: 'burp_request_failed', message: 'answered 504.' }, 502);
    await populate();
    const message = await screen.findByText(/Nothing got through Burp Suite, 1 request failed\. GET \/pet: answered 504\./);
    expect(message.closest('.af-callout')).toHaveClass('af-callout--danger');
  });
});
