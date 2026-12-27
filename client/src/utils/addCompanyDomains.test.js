import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import ReverseWhoisModal from '../modals/ReverseWhoisModal';
import { addCompanyDomains, describeLeftOut } from './addCompanyDomains';

test('a pasted list is sent one by one, and what was refused stays in the field', async () => {
  const sent = [];
  const post = async (domain) => {
    sent.push(domain);
    return domain.includes('.')
      ? { ok: true, status: 201, json: async () => ({}) }
      : { ok: false, status: 400, json: async () => ({ message: `"${domain}" is not a domain name.` }) };
  };
  let shown = '';
  const add = async (text) => {
    const { leftOut } = await addCompanyDomains(post, text);
    shown = describeLeftOut(leftOut);
    return leftOut.map((entry) => entry.name);
  };
  render(<ReverseWhoisModal show handleClose={() => {}} companyName="Example" onDomainAdd={add} />);
  const field = screen.getByLabelText('Add discovered domains');
  fireEvent.change(field, { target: { value: 'https://admin.example.com/path?x=1, a.example.net,b.example.net a.example.net nonsense' } });
  fireEvent.click(screen.getByRole('button', { name: 'Add domains' }));
  await waitFor(() => expect(field).toHaveValue('nonsense'));
  expect(sent).toEqual(['https://admin.example.com/path?x=1', 'a.example.net', 'b.example.net', 'nonsense']);
  expect(shown).toBe('Not added: nonsense. "nonsense" is not a domain name.');
});
