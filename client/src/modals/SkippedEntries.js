import React from 'react';
import { Callout, DataTable } from '../components/ui';
import { formatCount } from '../utils/formatters';

const COLUMNS = [
  { key: 'name', label: 'Entry', type: 'text', mono: true },
  { key: 'reason', label: 'Why', type: 'text', wrap: true },
];

export function CoveredWarning({ entries }) {
  if (!entries.some((entry) => entry.covered)) return null;
  return (
    <Callout tone="warning" compact>
      Some entries that are out of scope are still covered by a wildcard target below. Leave
      those hosts alone, or do not import the wildcard.
    </Callout>
  );
}

/** What an import leaves out, and why. */
export default function SkippedEntries({ tableId, entries }) {
  if (entries.length === 0) return null;
  return (
    <section className="af-form-stack" aria-label="Not imported">
      <strong>Not imported ({formatCount(entries.length)})</strong>
      <DataTable
        tableId={tableId}
        noun={{ one: 'entry', many: 'entries' }}
        rows={entries}
        columns={COLUMNS}
        rowKey={(entry) => `${entry.name} ${entry.reason}`}
        maxHeight="30vh"
      />
    </section>
  );
}
