import React from 'react';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import OwnToolSettings, { ownToolSettingsPayload } from './OwnToolSettings';

const TOOL = {
  slug: 'tlsx',
  spec: {
    name: 'tlsx',
    settings: [
      { key: 'words', label: 'Words', kind: 'text', default: 'one' },
      { key: 'conns', label: 'Connections', kind: 'number', default: 300, min: 1, max: 1000 },
      { key: 'loud', label: 'Loud', kind: 'switch', default: false, adds: '-v' },
    ],
  },
};

function Form() {
  const [settings, setSettings] = React.useState({});
  return <OwnToolSettings tool={TOOL} settings={settings} onChange={(k, v) => setSettings((s) => ({ ...s, [k]: v }))} />;
}

afterEach(cleanup);

describe('settings of an own tool', () => {
  it('keeps what is typed: a space at the end, and an empty number field', () => {
    render(<Form />);
    fireEvent.change(screen.getByLabelText('Words'), { target: { value: 'two ' } });
    expect(screen.getByLabelText('Words')).toHaveValue('two ');
    fireEvent.change(screen.getByLabelText('Connections'), { target: { value: '' } });
    expect(screen.getByLabelText('Connections')).not.toHaveValue(300);
  });

  it('saves only what differs from the tool, and names a value the tool refuses', () => {
    expect(ownToolSettingsPayload(TOOL, { words: 'one', conns: '500', loud: 'true', gone: 'x' })).toEqual({
      settings: { conns: 500, loud: true },
    });
    expect(ownToolSettingsPayload(TOOL, { conns: '5000' }).error).toBe(
      'tlsx, Connections: Needs to be at most 1000.'
    );
  });
});
