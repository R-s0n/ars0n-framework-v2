import React, { useState } from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import SegmentedControl from './SegmentedControl';

const OPTIONS = [
  { value: 'direct', label: 'Direct', count: 120 },
  { value: 'adjacent', label: 'Adjacent', count: 40 },
  { value: 'all', label: 'All' },
];

function ControlledSegment({ initial = 'direct', options = OPTIONS, onChangeSpy = vi.fn() }) {
  const [value, setValue] = useState(initial);
  return (
    <SegmentedControl
      aria-label="Endpoint scope"
      options={options}
      value={value}
      onChange={(next) => {
        setValue(next);
        onChangeSpy(next);
      }}
    />
  );
}

describe('SegmentedControl primitive', () => {
  test('renders radiogroup and radios with aria-checked, roving tabindex, and counts', () => {
    render(<ControlledSegment />);

    const group = screen.getByRole('radiogroup', { name: 'Endpoint scope' });
    expect(group).toHaveClass('af-seg');

    const radios = screen.getAllByRole('radio');
    expect(radios).toHaveLength(3);
    expect(radios[0]).toHaveAttribute('aria-checked', 'true');
    expect(radios[0]).toHaveAttribute('tabindex', '0');
    expect(radios[0]).toHaveTextContent('Direct120');

    expect(radios[1]).toHaveAttribute('aria-checked', 'false');
    expect(radios[1]).toHaveAttribute('tabindex', '-1');
    expect(radios[1]).toHaveTextContent('Adjacent40');

    expect(radios[2]).toHaveAttribute('aria-checked', 'false');
    expect(radios[2]).toHaveAttribute('tabindex', '-1');
    expect(radios[2]).toHaveTextContent('All');
  });

  test('moves selection and focus with Arrow keys, Home, and End (wrapping and skipping disabled)', () => {
    const onChangeSpy = vi.fn();
    const optsWithDisabled = [
      { value: 'company', label: 'Company', count: 3 },
      { value: 'wildcard', label: 'Wildcard', count: 12, disabled: true },
      { value: 'url', label: 'URL', count: 8 },
    ];
    render(<ControlledSegment initial="company" options={optsWithDisabled} onChangeSpy={onChangeSpy} />);

    const radios = screen.getAllByRole('radio');
    radios[0].focus();

    fireEvent.keyDown(radios[0], { key: 'ArrowRight' });
    expect(radios[2]).toHaveAttribute('aria-checked', 'true');
    expect(document.activeElement).toBe(radios[2]);
    expect(onChangeSpy).toHaveBeenLastCalledWith('url');

    fireEvent.keyDown(radios[2], { key: 'ArrowRight' });
    expect(radios[0]).toHaveAttribute('aria-checked', 'true');
    expect(document.activeElement).toBe(radios[0]);
    expect(onChangeSpy).toHaveBeenLastCalledWith('company');

    fireEvent.keyDown(radios[0], { key: 'ArrowLeft' });
    expect(radios[2]).toHaveAttribute('aria-checked', 'true');
    expect(document.activeElement).toBe(radios[2]);

    fireEvent.keyDown(radios[2], { key: 'Home' });
    expect(radios[0]).toHaveAttribute('aria-checked', 'true');
    expect(document.activeElement).toBe(radios[0]);

    fireEvent.keyDown(radios[0], { key: 'End' });
    expect(radios[2]).toHaveAttribute('aria-checked', 'true');
    expect(document.activeElement).toBe(radios[2]);
  });

  test('clicking a radio updates selection and ignores clicks on already selected item', () => {
    const onChangeSpy = vi.fn();
    render(<ControlledSegment onChangeSpy={onChangeSpy} />);

    const radios = screen.getAllByRole('radio');
    fireEvent.click(radios[0]);
    expect(onChangeSpy).not.toHaveBeenCalled();

    fireEvent.click(radios[1]);
    expect(onChangeSpy).toHaveBeenCalledWith('adjacent');
    expect(radios[1]).toHaveAttribute('aria-checked', 'true');
  });
});
