import { describe, it, expect, afterEach } from 'vitest';
import { render, screen, cleanup, within } from '@testing-library/react';
import KeyMetricsBar from './KeyMetricsBar';

afterEach(cleanup);

const metric = (kind, label, value, extra = {}) => ({
  kind, label, value, side: '', tone: '', active: false, href: `#/wildcard/${kind}?t=t1`, title: `${label} title`, ...extra,
});

describe('KeyMetricsBar', () => {
  it('renders nothing without a number', () => {
    const { container, rerender } = render(<KeyMetricsBar items={[]} />);
    expect(container).toBeEmptyDOMElement();
    rerender(<KeyMetricsBar />);
    expect(container).toBeEmptyDOMElement();
  });

  it('shows the numbers in order, as links with names that read well', () => {
    render(
      <KeyMetricsBar
        items={[
          metric('subdomains', 'Subdomains', 1284, { side: '14 new', tone: 'new' }),
          metric('web', 'Live web servers', 312),
          metric('targets', 'URL targets picked', null, { side: 'from lesson 4.1', tone: 'hint' }),
          metric('findings', 'Findings', 0),
        ]}
      />
    );

    const links = within(screen.getByRole('group', { name: 'Key metrics' })).getAllByRole('link');
    expect(links.map((a) => a.getAttribute('aria-label'))).toEqual([
      '1,284 Subdomains, 14 new',
      '312 Live web servers',
      'URL targets picked, no number yet, from lesson 4.1',
      '0 Findings',
    ]);
    expect(links.map((a) => a.querySelector('.af-metric-value').textContent)).toEqual(['1,284', '312', '-', '0']);
    expect(links[0]).toHaveAttribute('href', '#/wildcard/subdomains?t=t1');
    expect(links[0]).toHaveAttribute('title', 'Subdomains title');
  });

  it('marks what is new, what runs, and what has no number yet', () => {
    render(
      <KeyMetricsBar
        items={[
          metric('a', 'Subdomains', 1190, { side: 'ShuffleDNS is running', tone: 'running', active: true }),
          metric('b', 'Live web servers', 298, { side: '3 new', tone: 'new' }),
          metric('c', 'Findings', null, { side: 'from lesson 5', tone: 'hint' }),
        ]}
      />
    );

    expect(screen.getByText('ShuffleDNS is running')).toHaveClass('is-running');
    expect(screen.getByText('3 new')).toHaveClass('is-new');
    expect(screen.getByText('-')).toHaveClass('is-empty');
    const [running, idle] = screen.getAllByRole('link');
    expect(running).toHaveClass('is-active');
    expect(running).toHaveAttribute('aria-current', 'true');
    expect(idle).not.toHaveClass('is-active');
    expect(idle).not.toHaveAttribute('aria-current');
  });

  it('is not a live region, so a running scan does not talk over the user', () => {
    const { container } = render(<KeyMetricsBar items={[metric('a', 'Findings', 2)]} />);
    expect(container.querySelector('[aria-live], [role="status"], [role="alert"]')).toBeNull();
  });
});
