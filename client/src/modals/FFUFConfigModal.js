import React, { useRef, useState } from 'react';
import { AppModal, Button, EmptyState } from '../components/ui';
import { FuzzComposer } from './FuzzComposer';

export const FFUFConfigModal = ({ show, handleClose, onHide, activeTarget }) => {
  const closeFn = onHide || handleClose;
  const composerRef = useRef(null);
  const [runControl, setRunControl] = useState({ running: false, canRun: false });

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="full"
      surface="workspace"
      bodyFlush
      title="Configure ffuf scan flow"
      lead={activeTarget?.scope_target || 'Select a target first'}
      headerActions={
        activeTarget ? (
          <Button
            tier="primary"
            size="sm"
            busy={runControl.running}
            disabled={!runControl.canRun || runControl.running}
            onClick={() => composerRef.current?.runFlow?.()}
          >
            {runControl.running ? 'Running ffuf flow...' : 'Run ffuf flow'}
          </Button>
        ) : null
      }
    >
      <div className="af-a6-body">
        {!activeTarget ? (
          <div className="af-a6-scroll">
            <EmptyState
              icon="bi-sliders"
              title="No active target"
              body="Select a URL scope target before configuring an ffuf scan flow."
            />
          </div>
        ) : (
          <FuzzComposer
            ref={composerRef}
            tool="ffuf"
            targetId={activeTarget.id}
            hideFooterRunButton
            onRunControlChange={setRunControl}
          />
        )}
      </div>
    </AppModal>
  );
};

export default FFUFConfigModal;
