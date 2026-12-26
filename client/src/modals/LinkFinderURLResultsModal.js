import React, { useState } from 'react';
import { AppModal, StatusPill } from '../components/ui';
import { CrawlerResultsTable } from './CrawlerResultsSheet';
import { formatTimestamp } from '../utils/formatters';

export const LinkFinderURLResultsModal = ({
  show,
  handleClose,
  activeTarget,
  mostRecentLinkFinderURLScan,
}) => {
  const [footerMeta, setFooterMeta] = useState('');

  const leadParts = [];
  if (activeTarget?.scope_target) leadParts.push(activeTarget.scope_target);
  leadParts.push('Archive and JavaScript mining');
  if (mostRecentLinkFinderURLScan?.created_at) {
    leadParts.push(`completed ${formatTimestamp(mostRecentLinkFinderURLScan.created_at)}`);
  }

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="LinkFinder results"
      lead={leadParts.join(' \u00b7 ')}
      badge={
        mostRecentLinkFinderURLScan ? (
          <StatusPill status={mostRecentLinkFinderURLScan.status} />
        ) : null
      }
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      <CrawlerResultsTable
        activeTarget={activeTarget}
        tool="linkfinder"
        scan={mostRecentLinkFinderURLScan}
        show={show}
        showHostSummary={false}
        onFooterMetaChange={setFooterMeta}
      />
    </AppModal>
  );
};

export default LinkFinderURLResultsModal;
