import React from 'react';
import { Button, EmptyState } from '../../components/ui';

/**
 * Shared step body for nested workflow hand-over steps (Company -> Wildcard,
 * Company -> URL, Wildcard -> URL). Replaced with the full server-backed
 * children table, status chips, and batch-add workflow in the migration commit.
 */
export default function NestedWorkflowStepBody({ ws, opens = 'wildcard', from = 'root-domains' }) {
  const isWildcard = opens === 'wildcard';
  const targetLabel = ws?.activeTarget?.scope_target || 'this target';

  const handleOpenAdd = () => {
    if (isWildcard) {
      ws?.handleOpenAddWildcardTargetsModal?.();
    } else if (from === 'onprem-live-web-servers') {
      ws?.handleLiveWebServersResults?.();
    } else {
      ws?.handleOpenMetaDataModal?.();
    }
  };

  return (
    <div className="af-nested-wf-placeholder">
      <EmptyState
        title={isWildcard ? 'Work root domains in their own Wildcard workflow' : 'Work live web servers in their own URL workflow'}
        body={
          isWildcard
            ? `Turn ${targetLabel}'s consolidated root domains into wildcard targets. Subdomains and live web servers found there flow back into Full attack surface when you consolidate it.`
            : `Turn ${targetLabel}'s live web servers into URL targets so each application gets its own crawling, endpoint, and attack workflow.`
        }
        action={
          <Button tier="primary" size="md" onClick={handleOpenAdd}>
            {isWildcard ? 'Add wildcard targets' : 'Review live web servers'}
          </Button>
        }
      />
    </div>
  );
}
