import { render, screen } from '@testing-library/react';
import OwnerName, { isDoubtfulOwner } from './OwnerName';

test.each([
  ['ACME-AS Acme Corporation', 'Acme', false],
  ['AS-ACME Holding', 'acme', false],
  ['ACMESHOP-2', 'Acme Shop', false],
  ['Acme Shop', 'AcmeShop, Inc.', false],
  ['BIGACME-AS Acme of Somewhere', 'Acme', false],
  ['BIGACMEPLC-AS-AP BIGACME PLC.', 'Acme', true],
  ['Example Holding', 'Acme', true],
  ['ÉACME', 'acme', true],
  ['', 'Acme', false],
  ['Example Holding', '', false],
  ['Limited Run', 'Limited', false],
])('owner %s for %s is doubtful: %s', (owner, company, doubtful) => {
  expect(isDoubtfulOwner(owner, company)).toBe(doubtful);
});

test('a doubtful owner stays readable and gets a mark', () => {
  const { container, rerender } = render(<OwnerName owner="BIGACME PLC" company="Acme" />);
  expect(container).toHaveTextContent('BIGACME PLC Check the owner');
  expect(screen.getByTitle('No word in this name starts with "Acme"')).toBeInTheDocument();
  rerender(<OwnerName owner="Acme Corporation" company="Acme" />);
  expect(container.textContent).toBe('Acme Corporation');
});
