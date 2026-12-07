import { useState } from 'react';
import {
  IxApplication,
  IxApplicationHeader,
  IxAvatar,
  IxButton,
  IxContent,
  IxIconButton,
  IxMenu,
  IxMenuItem,
  IxPill,
} from '@siemens/ix-react';
import {
  iconBug,
  iconAi,
  iconCogwheel,
  iconHierarchy,
  iconHome,
  iconInfoFeed,
  iconLightDark,
  iconShieldBroken,
} from '@siemens/ix-icons/icons';
import { useFindings, useMe, useOverview } from './api/hooks';
import { ChatPage } from './features/chat/ChatPage';
import { AdvisoryFeed } from './features/feed/AdvisoryFeed';
import { FindingsPage } from './features/findings/FindingsPage';
import { RelationshipsPage } from './features/graph/RelationshipsPage';
import type { CellSelection } from './features/heatmap/Heatmap';
import { MatchesPage } from './features/matches/MatchesPage';
import { OverviewPage } from './features/overview/OverviewPage';
import { SettingsPage } from './features/settings/SettingsPage';
import { routeHref, useHashRoute, type Route } from './lib/router';
import { READINESS_VARIANT } from './lib/status';
import { useThemeMode } from './lib/theme';

const MENU: { route: Route; label: string; icon: string }[] = [
  { route: 'overview', label: 'Overview', icon: iconHome },
  { route: 'findings', label: 'Findings', icon: iconBug },
  { route: 'matches', label: 'Threat matches', icon: iconShieldBroken },
  { route: 'feed', label: 'Advisory feed', icon: iconInfoFeed },
  { route: 'graph', label: 'Relationships', icon: iconHierarchy },
  { route: 'chat', label: 'Copilot chat', icon: iconAi },
];

function initials(name: string): string {
  return name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() ?? '')
    .join('');
}

export function App() {
  const [route, go] = useHashRoute();
  const [mode, setMode] = useThemeMode();
  const me = useMe();
  const overview = useOverview();
  const findings = useFindings();
  const [selection, setSelection] = useState<CellSelection | null>(null);

  const readiness = overview.data?.readiness;
  const areaName = selection ? overview.data?.areas.find((a) => a.key === selection.area)?.name : undefined;
  const openCount = (findings.data ?? []).filter((f) => (f.status ?? 'open') === 'open').length;
  const contextLabel = selection
    ? `${areaName ?? selection.area} · ${selection.module}`
    : `Overview · ${openCount} open findings in scope`;

  return (
    <IxApplication theme="rgsec" colorSchema={mode} skipLinkMainTarget="main-content">
      <IxApplicationHeader name="RG+ Security Posture">
        <IxPill variant="neutral" outline aria-label="Scope">
          {me.data ? `${me.data.upn} · all resource groups` : 'Not signed in'}
        </IxPill>
        {readiness && (
          <IxPill variant={READINESS_VARIANT[readiness]} aria-live="polite">
            Readiness: {readiness}
          </IxPill>
        )}
        <IxIconButton
          variant="subtle-tertiary"
          icon={iconLightDark}
          aria-label={`Switch to ${mode === 'dark' ? 'light' : 'dark'} theme`}
          onClick={() => setMode(mode === 'dark' ? 'light' : 'dark')}
        />
        {me.isError ? (
          // Server-side Entra sign-in flow; no tokens are handled in the browser.
          <IxButton variant="secondary" href="/auth/login">
            Sign in
          </IxButton>
        ) : (
          <IxAvatar
            username={me.data?.name ?? 'User'}
            extra={me.data?.roles.join(', ')}
            initials={me.data ? initials(me.data.name) : undefined}
          />
        )}
      </IxApplicationHeader>

      <IxMenu i18nAriaLabelMenu="Sections">
        {MENU.map((m) => (
          <IxMenuItem
            key={m.route}
            icon={m.icon}
            href={routeHref(m.route)}
            active={route === m.route}
            home={m.route === 'overview'}
            onClick={() => go(m.route)}
          >
            {m.label}
          </IxMenuItem>
        ))}
        <IxMenuItem
          slot="bottom"
          icon={iconCogwheel}
          href={routeHref('settings')}
          active={route === 'settings'}
          onClick={() => go('settings')}
        >
          Settings &amp; about
        </IxMenuItem>
      </IxMenu>

      <IxContent id="main-content" tabIndex={-1}>
        {route === 'overview' && <OverviewPage selection={selection} onSelect={setSelection} />}
        {route === 'findings' && <FindingsPage />}
        {route === 'matches' && <MatchesPage />}
        {route === 'feed' && <AdvisoryFeed />}
        {route === 'graph' && <RelationshipsPage />}
        {route === 'chat' && (
          <ChatPage
            contextLabel={contextLabel}
            context={selection ? { area: selection.area, module: selection.module } : {}}
          />
        )}
        {route === 'settings' && <SettingsPage mode={mode} onModeChange={setMode} />}
      </IxContent>
    </IxApplication>
  );
}
