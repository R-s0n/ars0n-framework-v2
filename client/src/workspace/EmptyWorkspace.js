import React, { useMemo } from 'react';
import { Button, Callout } from '../components/ui';
import { TARGET_TYPES } from '../data/targetTypes';
import { ADD_TARGET_METHODS } from '../data/addTargetMethods';
import { PRACTICE_TARGETS } from '../data/practiceTargets';
import { useAuth } from '../contexts/AuthContext';

function joinPhrases(items) {
  if (items.length === 0) return '';
  if (items.length === 1) return items[0];
  if (items.length === 2) return `${items[0]} or ${items[1]}`;
  return `${items.slice(0, -1).join(', ')} or ${items[items.length - 1]}`;
}

function formatMethodLine(methods) {
  const shown = methods.slice(0, 3).map((m) =>
    m.status === 'coming-soon' ? `${m.name} (coming soon)` : m.name
  );
  const extra = methods.length - shown.length;
  if (extra > 0) {
    shown.push(`+${extra} more`);
  }
  return shown.join(' · ');
}

/**
 * Inline Empty workspace rendered when zero scope targets exist (BUILD-SPEC 1.13).
 */
export default function EmptyWorkspace({
  onAddTarget,
  onOpenMethodChooser,
  targetTypes = TARGET_TYPES,
  methods = ADD_TARGET_METHODS,
}) {
  const { user, isAdmin } = useAuth();
  const canAdminOps = !user || isAdmin;

  const visibleMethods = useMemo(
    () => methods.filter((m) => !m.adminOnly || canAdminOps),
    [methods, canAdminOps]
  );
  const fileMethods = useMemo(
    () => visibleMethods.filter((m) => m.intent === 'file'),
    [visibleMethods]
  );
  const platformMethods = useMemo(
    () => visibleMethods.filter((m) => m.intent === 'platform'),
    [visibleMethods]
  );

  const typePhrases = joinPhrases(targetTypes.map((t) => t.phrase));
  const typeTagLine = targetTypes.map((t) => t.tag).join(' · ');

  return (
    <div className="af-empty-ws">
      <div className="af-empty-ws-head">
        <h1>Start with a scope target</h1>
        <p className="af-empty-ws-lead">
          A scope target is what you hunt on: {typePhrases}. Each type opens its own workflow. Add
          one, or bring in work you already have.
        </p>
      </div>

      <div className="af-empty-cards">
        <article className="af-empty-card">
          <div className="af-empty-card-tags">{typeTagLine}</div>
          <h3>Add a scope target</h3>
          <p className="af-empty-card-line">Type it in as written in the program&apos;s scope.</p>
          <div className="af-empty-card-action">
            <Button tier="primary" size="lg" onClick={() => onAddTarget?.()}>
              Add scope target
            </Button>
          </div>
        </article>

        <article className="af-empty-card">
          <div className="af-empty-card-tags">{formatMethodLine(fileMethods)}</div>
          <h3>Import a file</h3>
          <p className="af-empty-card-line">
            Restore an export from another install, or create targets from a program&apos;s scope
            file.
          </p>
          <div className="af-empty-card-action">
            <Button
              tier="secondary"
              size="lg"
              onClick={() => onOpenMethodChooser?.('file')}
            >
              Import a file
            </Button>
          </div>
        </article>

        <article className="af-empty-card">
          <div className="af-empty-card-tags">{formatMethodLine(platformMethods)}</div>
          <h3>Connect a platform</h3>
          <p className="af-empty-card-line">
            Pull in-scope assets straight from your bug bounty programs.
          </p>
          <div className="af-empty-card-action">
            <Button
              tier="secondary"
              size="lg"
              onClick={() => onOpenMethodChooser?.('platform')}
            >
              Connect a platform
            </Button>
          </div>
        </article>

        <article className="af-empty-card">
          <div className="af-empty-card-tags">{PRACTICE_TARGETS.slice(0, 2).map((p) => p.name).join(' \u00b7 ')}</div>
          <h3>Practice first</h3>
          <p className="af-empty-card-line">
            No program yet? Scan a site whose owner invites everyone to test on it.
          </p>
          <div className="af-empty-card-action">
            <Button tier="secondary" size="lg" onClick={() => onAddTarget?.({ practice: true })}>
              Choose a practice site
            </Button>
          </div>
        </article>
      </div>

      <div className="af-empty-ws-callout">
        <Callout tone="info">
          New to the framework? The{' '}
          <a href="#/knowledge-base" className="af-inline-link">
            Knowledge base
          </a>{' '}
          walks through each workflow step by step.
        </Callout>
      </div>
    </div>
  );
}
