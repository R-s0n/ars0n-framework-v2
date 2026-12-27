import React from 'react';
import Callout from './Callout';
import { ErrorBanner } from './StateBlocks';

/** What a run could not do, in the server's words. If the run has results all the same, it is a warning. */
export default function RunErrorNote({ run }) {
  if (!run?.error) return null;
  return run.status === 'success'
    ? <Callout tone="warning" compact className="mb-3">{run.error}</Callout>
    : <ErrorBanner error={run.error} />;
}
