import React, { useCallback, useEffect, useRef, useState } from 'react';
import { OverflowMenu } from '../components/ui';

/**
 * Account disclosure menu in the 60px toolbar (BUILD-SPEC 1.6.2).
 * Built over OverflowMenu with a custom trigger and 44px items.
 */
export default function ToolbarMenu({
  user,
  isAdmin,
  workspaceHref = '#/',
  onOpenAccountSecurity,
  onOpenTeamAdmin,
  onSignOut,
}) {
  const [versionText, setVersionText] = useState(null);
  const [narrowViewport, setNarrowViewport] = useState(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(max-width: 959px)').matches
      : false
  );
  const fetchedVersionRef = useRef(false);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return undefined;
    const mq = window.matchMedia('(max-width: 959px)');
    const onChange = (e) => setNarrowViewport(e.matches);
    setNarrowViewport(mq.matches);
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, []);

  const handleOpenChange = useCallback((isOpen) => {
    if (!isOpen || fetchedVersionRef.current) return;
    fetchedVersionRef.current = true;
    fetch('/api/version')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!data?.version) return;
        const commit = data.commit ? String(data.commit).slice(0, 7) : '';
        setVersionText(commit ? `Version ${data.version} (${commit})` : `Version ${data.version}`);
      })
      .catch(() => {});
  }, []);

  const displayName = user?.display_name || user?.email || 'Account';
  const roleLabel = isAdmin ? 'Admin' : 'Member';

  const items = [];

  if (user) {
    items.push({
      type: 'header',
      content: (
        <div className="af-acct-hdr">
          <div className="af-acct-hdr-row">
            <span className="af-acct-name">{displayName}</span>
            <span className="af-badge">{roleLabel}</span>
          </div>
          {user.email && user.display_name && (
            <div className="af-acct-email">{user.email}</div>
          )}
        </div>
      ),
    });
  }

  if (narrowViewport) {
    items.push(
      { type: 'caption', label: 'Go to' },
      { id: 'nav-workspace', label: 'Workspace', href: workspaceHref },
      { id: 'nav-workflows', label: 'Workflows', href: '#/workflows' },
      { id: 'nav-global-scans', label: 'Global scans', href: '#/global-scans' },
      { id: 'nav-knowledge-base', label: 'Knowledge base', href: '#/knowledge-base' },
      { id: 'nav-docs', label: 'Docs', href: '#/docs' },
      { id: 'nav-tools', label: 'Tools', href: '#/tools' },
      { type: 'separator' }
    );
  }

  if (onOpenAccountSecurity) {
    items.push({
      id: 'account-security',
      label: 'Account security',
      icon: 'bi-shield-lock',
      onClick: onOpenAccountSecurity,
    });
  }

  if (isAdmin && onOpenTeamAdmin) {
    items.push({
      id: 'team-admin',
      label: 'Team and audit log',
      icon: 'bi-people',
      onClick: onOpenTeamAdmin,
    });
  }

  items.push(
    { type: 'separator' },
    { type: 'caption', label: 'More from rs0n' },
    {
      id: 'about-rs0n',
      label: 'Who is rs0n?',
      icon: 'bi-person-badge',
      href: 'https://rs0n.xyz',
      external: true,
    },
    {
      id: 'about-community',
      label: 'Got questions? Ask the community',
      icon: 'bi-chat-dots',
      href: 'https://rs0n.win',
      external: true,
    },
    {
      id: 'about-tools',
      label: 'Webhooks, scanners and payloads',
      icon: 'bi-tools',
      href: 'https://rs0n.io',
      external: true,
    },
    {
      id: 'about-youtube',
      label: 'YouTube channel',
      icon: 'bi-youtube',
      href: 'https://www.youtube.com/@rs0n_live',
      external: true,
    },
    {
      id: 'about-github',
      label: 'GitHub',
      icon: 'bi-github',
      href: 'https://github.com/R-s0n',
      external: true,
    },
    {
      id: 'about-coffee',
      label: 'Buy me a coffee',
      icon: 'bi-cup-hot',
      href: 'https://coff.ee/rs0n.evolv3',
      external: true,
    }
  );

  if (versionText) {
    items.push({
      type: 'footer',
      content: <div className="af-acct-version">{versionText}</div>,
    });
  }

  if (user && onSignOut) {
    items.push(
      { type: 'separator' },
      {
        id: 'sign-out',
        label: 'Sign out',
        icon: 'bi-box-arrow-right',
        onClick: onSignOut,
      }
    );
  }

  return (
    <OverflowMenu
      items={items}
      label={`Account menu, ${displayName}`}
      align="right"
      itemHeight="tall"
      minWidth={300}
      onOpenChange={handleOpenChange}
      renderTrigger={(triggerProps) => (
        <button
          {...triggerProps}
          type="button"
          className="af-tb-btn af-tb-acct-btn"
          aria-label={`Account menu, ${displayName}`}
        >
          <i className="bi bi-person-circle af-tb-acct-ico" aria-hidden="true" />
          <i className="bi bi-chevron-down af-tb-acct-chev" aria-hidden="true" />
        </button>
      )}
    />
  );
}
