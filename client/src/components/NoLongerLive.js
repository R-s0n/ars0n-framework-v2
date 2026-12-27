import React from 'react';
import { Form } from 'react-bootstrap';
import { StatusPill } from './ui';
import { COLUMN_TYPES } from '../data/columnTypes';
import { formatCount } from '../utils/formatters';

// httpx marks a server that stopped answering. Its status, title and score are from its last answer,
// so the lists leave it out until someone asks for it.
export const isNoLongerLive = (server) => Boolean(server?.no_longer_live);

export function NoLongerLiveSwitch({ id, count, checked, onChange }) {
  if (count === 0) return null;
  return (
    <Form.Check
      type="switch"
      id={id}
      label={`Show servers that are no longer live (${formatCount(count)})`}
      checked={checked}
      onChange={(e) => onChange(e.target.checked)}
    />
  );
}

// Takes the place of a table's own URL cell and adds the mark.
export const renderServerUrl = (server, meta) => (
  <>
    {COLUMN_TYPES.url.render(server.url || '', server, meta)}
    {isNoLongerLive(server) && <StatusPill label="No longer live" tone="off" />}
  </>
);

export const ALL_SERVERS_GONE = {
  title: 'No server is live now',
  description: 'Every server found earlier stopped answering. Turn on the switch above to see them.',
};
