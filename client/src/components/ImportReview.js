import React from 'react';
import { Callout, DataTable } from './ui';
import { countOf, formatCount } from '../utils/formatters';
import { COMMON_TLDS } from '../utils/scopeImport';

const SKIPPED_COLUMNS = [
  { key: 'name', label: 'Entry', type: 'text', mono: true },
  { key: 'reason', label: 'What happens', type: 'text' },
];

export const EMPTY_REVIEW = { skipped: [], notes: [], rules: [] };

/** What a person has to know before an import: what stays out, and by which rule. `children` is the picker. */
export function ImportReview({ targets, selected, review, children }) {
  const picked = new Set(targets.filter((t) => selected.has(t.id)).map((t) => t.scope_target));
  const rules = review.rules.filter((rule) => picked.has(rule.scope_target));
  return (
    <>
      {review.notes.map((note) => (
        <Callout key={note} tone="warning" compact>{note}</Callout>
      ))}
      {review.skipped.some((entry) => entry.openEnd) && (
        <Callout tone="warning" compact>
          Some entries that are out of scope cannot become a rule. Read them in the list below and keep away
          from them yourself.
        </Callout>
      )}
      {review.skipped.some((entry) => entry.covered) && (
        <Callout tone="warning" compact>
          Some entries that are switched off are still covered by a wildcard target below. Leave those hosts
          alone, or do not import the wildcard.
        </Callout>
      )}
      {rules.length > 0 && (
        <Callout tone="info" compact>
          The import also saves {countOf(rules.length, 'scope rules')}, so that no tool visits what is out
          of scope. You find them under Scope rules in the menu of each target.
        </Callout>
      )}
      {targets.some((t) => t.original) && (
        <Callout tone="info" compact>
          TLD wildcards (*.domain.*) were expanded to common TLDs: {COMMON_TLDS.join(', ')}. These are guesses.
          Tick only those that belong to the program.
        </Callout>
      )}
      {children}
      {review.skipped.length > 0 && (
        <section className="af-form-stack" aria-label="Not imported">
          <strong>Not imported ({formatCount(review.skipped.length)})</strong>
          <DataTable
            tableId="import-skipped"
            noun={{ one: 'entry', many: 'entries' }}
            rows={review.skipped}
            columns={SKIPPED_COLUMNS}
            rowKey={(entry) => entry.id}
            maxHeight="30vh"
          />
        </section>
      )}
    </>
  );
}

export function ImportResult({ result }) {
  return (
    <Callout tone={result.failed > 0 || result.rulesFailed.length > 0 ? 'warning' : 'success'} compact>
      <strong>Import complete.</strong> Imported {result.success} of {result.total} targets.
      {result.alreadyAdded > 0
        && ` ${formatCount(result.alreadyAdded)} ${result.alreadyAdded === 1 ? 'was' : 'were'} already in your target list.`}
      {result.rules > 0 && ` Saved ${countOf(result.rules, 'scope rules')}.`}
      {result.errors.length > 0 && (
        <ul className="af-drawer-md-list mt-1 mb-0">
          {result.errors.map((e) => <li key={e}>{e}</li>)}
        </ul>
      )}
      {result.rulesFailed.length > 0 && (
        <div className="mt-1">
          These scope rules were not saved. Add them under Scope rules in the menu of the target before you scan it:
          <ul className="af-drawer-md-list mb-0">
            {result.rulesFailed.map((e) => <li key={e}>{e}</li>)}
          </ul>
        </div>
      )}
    </Callout>
  );
}
