import React, { useEffect } from 'react';
import { AppModal } from '../components/ui';
import ScopeRules, { useScopeRules } from '../components/ScopeRules';

const HOLDS_FOR = {
  Company: ' and for the wildcards and URLs below it',
  Wildcard: ' and for the URLs below it',
};

export default function ScopeRulesModal({ target, onHide }) {
  const [scope, load] = useScopeRules(target?.id);
  useEffect(() => { load(); }, [load]);

  return (
    <AppModal
      show={Boolean(target)}
      onHide={onHide}
      size="lg"
      title="Scope rules"
      lead={`They hold for ${target?.scope_target}${HOLDS_FOR[target?.type] || ''}. Every tool obeys them, and a deny rule always wins.`}
    >
      <ScopeRules urlTarget={target?.type === 'URL'} scopeTargetId={target?.id} scope={scope} onChanged={load} />
    </AppModal>
  );
}
