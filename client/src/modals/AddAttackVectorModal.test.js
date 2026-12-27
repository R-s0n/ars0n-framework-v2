import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import AddAttackVectorModal from './AddAttackVectorModal';

const submitted = async (choose) => {
  const sent = [];
  global.fetch = vi.fn((url, init) => {
    sent.push(JSON.parse(init.body));
    return Promise.resolve({ ok: true, json: () => Promise.resolve({ summary: 'ok', vectors: 1 }) });
  });
  render(<AddAttackVectorModal show handleClose={() => {}} activeTarget={{ id: 't1' }} />);
  fireEvent.change(screen.getByLabelText('Raw HTTP request'), {
    target: { value: 'GET /a?q=1 HTTP/1.1\nHost: shop.example.com\n\n' },
  });
  choose();
  fireEvent.click(screen.getByRole('button', { name: 'Add vector' }));
  await waitFor(() => expect(sent).toHaveLength(1));
  return sent[0];
};

test('a pasted request can be sent over http', async () => {
  const body = await submitted(() =>
    fireEvent.change(screen.getByLabelText('Send it over'), { target: { value: 'http' } }));
  expect(body.scheme).toBe('http');
});

test('left alone, the server picks the scheme from the target', async () => {
  const body = await submitted(() => {});
  expect(body.scheme).toBe('');
});
