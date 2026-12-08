import {
  IxCard,
  IxCardContent,
  IxCardTitle,
  IxKeyValue,
  IxKeyValueList,
  IxToggle,
  IxTypography,
} from '@siemens/ix-react';
import { useMe } from '../../api/hooks';
import { PageHeader } from '../../components/PageHeader';
import type { ThemeMode } from '../../lib/theme';
import { isMockMode } from '../../lib/env';

interface Props {
  mode: ThemeMode;
  onModeChange: (m: ThemeMode) => void;
}

export function SettingsPage({ mode, onModeChange }: Props) {
  const me = useMe();
  return (
    <>
      <PageHeader title="Settings & about" subtitle="Display preferences and product information" />
      <div className="page">
        <IxCard>
          <IxCardContent>
            <IxCardTitle>
              <IxTypography format="h4">Appearance</IxTypography>
            </IxCardTitle>
            <IxToggle
              checked={mode === 'dark'}
              textOn="Dark theme"
              textOff="Light theme"
              onCheckedChange={(e) => onModeChange(e.detail ? 'dark' : 'light')}
            />
          </IxCardContent>
        </IxCard>
        <IxCard>
          <IxCardContent>
            <IxCardTitle>
              <IxTypography format="h4">About</IxTypography>
            </IxCardTitle>
            <IxKeyValueList striped>
              <IxKeyValue label="Product" value="RG+ Security Posture Agent" labelPosition="left" />
              <IxKeyValue label="Data source" value={isMockMode ? 'Mock (MSW sample data)' : 'Backend API (/api)'} labelPosition="left" />
              <IxKeyValue label="Signed in as" value={me.data?.upn ?? 'Not signed in'} labelPosition="left" />
              <IxKeyValue label="Roles" value={me.data?.roles.join(', ') || '–'} labelPosition="left" />
              <IxKeyValue
                label="Advisory sources"
                value="The Hacker News (RSS), CISA KEV, GitHub Advisory Database (daily)"
                labelPosition="left"
              />
            </IxKeyValueList>
            <IxTypography format="body-sm" textColor="secondary" className="about-note">
              Sign-in uses Microsoft Entra ID on the server; the browser holds only a secure session cookie. External
              advisory text is shown as plain text with attribution and links to the original source.
            </IxTypography>
          </IxCardContent>
        </IxCard>
      </div>
    </>
  );
}
