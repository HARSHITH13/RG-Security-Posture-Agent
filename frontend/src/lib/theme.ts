import { useEffect, useState } from 'react';
import { themeSwitcher } from '@siemens/ix';

export type ThemeMode = 'light' | 'dark';

/** Light/dark mode via iX themeSwitcher (sets data-ix-color-schema on <html>). Default: light (not persisted). */
export function useThemeMode(): [ThemeMode, (m: ThemeMode) => void] {
  const [mode, setMode] = useState<ThemeMode>('light');
  useEffect(() => {
    themeSwitcher.setColorSchema(mode);
  }, [mode]);
  return [mode, setMode];
}
