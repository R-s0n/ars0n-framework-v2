import { render, screen, within } from '@testing-library/react';
import AddWildcardTargetsModal from './AddWildcardTargetsModal';

test('a domain without an investigation is not called a domain without SSL', async () => {
  render(
    <AddWildcardTargetsModal
      show
      handleClose={() => {}}
      consolidatedCompanyDomains={['new.example.test', 'plain.example.test']}
      investigateResults={[{ domain: 'plain.example.test', ssl: null, http: { status_code: 200 } }]}
    />
  );
  const row = async (domain) => (await screen.findByText(domain)).closest('tr, [role="row"]');
  expect(within(await row('new.example.test')).queryByText('No SSL')).toBeNull();
  expect(within(await row('plain.example.test')).getByText('No SSL')).toBeInTheDocument();
});
