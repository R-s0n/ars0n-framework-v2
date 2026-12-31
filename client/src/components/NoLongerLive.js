import React from 'react';
import { Form } from 'react-bootstrap';
import { StatusPill } from './ui';
import { COLUMN_TYPES } from '../data/columnTypes';
import { formatCount, formatAbsoluteTime } from '../utils/formatters';

// httpx marks a server that stopped answering. Its status, title and score are from its last answer,
// so the lists leave it out until someone asks for it.
export const isNoLongerLive = (server) => Boolean(server?.no_longer_live);

// A server that did not answer the newest Metadata run keeps what an earlier run found.
export const hasOlderData = (server) => Boolean(server?.metadata_missed_at);

export const olderDataSection = (server) => (hasOlderData(server) ? [{
  key: 'older-data',
  type: 'key-value',
  title: 'Older data',
  content: [{
    label: 'No answer',
    value: `This server did not answer the Metadata run of ${formatAbsoluteTime(server.metadata_missed_at)}. What you see here is from before.`,
  }],
}] : []);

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

// Takes the place of a table's own URL cell and adds the marks.
export const renderServerUrl = (server, meta) => (
  <span className="af-cell-marked">
    {COLUMN_TYPES.url.render(server.url || '', server, meta)}
    {isNoLongerLive(server) && <StatusPill label="No longer live" tone="off" />}
    {!isNoLongerLive(server) && hasOlderData(server) && <span className="af-cell-mark">older data</span>}
  </span>
);

export const ALL_SERVERS_GONE = {
  title: 'No server is live now',
  description: 'Every server found earlier stopped answering. Turn on the switch above to see them.',
};
