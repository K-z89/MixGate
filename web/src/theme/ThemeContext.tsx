import React, { createContext, useContext, useEffect, useMemo, useState } from 'react';

export type ThemeMode = 'dark' | 'light';
export type AccentTheme = 'emerald' | 'blue' | 'violet' | 'amber' | 'mono';

export interface AccentPreset {
  id: AccentTheme;
  labelEn: string;
  labelFa: string;
  darkSwatch: string;
  lightSwatch: string;
}

export const ACCENT_PRESETS: AccentPreset[] = [
  { id: 'emerald', labelEn: 'Emerald', labelFa: 'زمردی', darkSwatch: '#10B981', lightSwatch: '#059669' },
  { id: 'blue', labelEn: 'Blue', labelFa: 'آبی', darkSwatch: '#3B82F6', lightSwatch: '#2563EB' },
  { id: 'violet', labelEn: 'Violet', labelFa: 'بنفش', darkSwatch: '#8B5CF6', lightSwatch: '#7C3AED' },
  { id: 'amber', labelEn: 'Amber', labelFa: 'کهربایی', darkSwatch: '#F59E0B', lightSwatch: '#D97706' },
  { id: 'mono', labelEn: 'Monochrome', labelFa: 'تک‌رنگ', darkSwatch: '#E4E4E7', lightSwatch: '#18181B' },
];

const STORAGE_KEY = 'mixgate_theme';
const ACCENT_STORAGE_KEY = 'mixgate_accent';

interface ThemeContextValue {
  theme: ThemeMode;
  setTheme: (theme: ThemeMode) => void;
  toggleTheme: () => void;
  accent: AccentTheme;
  setAccent: (accent: AccentTheme) => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

function loadInitialTheme(): ThemeMode {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === 'light' || saved === 'dark') {
      return saved;
    }
  } catch {
  }
  return 'dark';
}

function loadInitialAccent(): AccentTheme {
  try {
    const saved = window.localStorage.getItem(ACCENT_STORAGE_KEY);
    if (saved === 'emerald' || saved === 'blue' || saved === 'violet' || saved === 'amber' || saved === 'mono') {
      return saved;
    }
  } catch {
  }
  return 'emerald';
}

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [theme, setThemeState] = useState<ThemeMode>(loadInitialTheme);
  const [accent, setAccentState] = useState<AccentTheme>(loadInitialAccent);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    root.style.colorScheme = theme;
    try {
      window.localStorage.setItem(STORAGE_KEY, theme);
    } catch {
    }
  }, [theme]);

  useEffect(() => {
    const root = document.documentElement;
    root.dataset.accent = accent;
    try {
      window.localStorage.setItem(ACCENT_STORAGE_KEY, accent);
    } catch {
    }
  }, [accent]);

  const value = useMemo<ThemeContextValue>(
    () => ({
      theme,
      setTheme: (next: ThemeMode) => setThemeState(next),
      toggleTheme: () => setThemeState((prev) => (prev === 'dark' ? 'light' : 'dark')),
      accent,
      setAccent: (next: AccentTheme) => setAccentState(next),
    }),
    [theme, accent],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    throw new Error('useTheme must be used within ThemeProvider');
  }
  return ctx;
}
