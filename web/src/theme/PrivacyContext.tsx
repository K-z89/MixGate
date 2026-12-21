import React, { createContext, useContext, useMemo, useState } from 'react';

interface PrivacyContextValue {
  privacyMode: boolean;
  setPrivacyMode: (enabled: boolean) => void;
  togglePrivacyMode: () => void;
  privacyClass: string;
}

const PrivacyContext = createContext<PrivacyContextValue | null>(null);

export function PrivacyProvider({ children }: { children: React.ReactNode }) {
  const [privacyMode, setPrivacyMode] = useState(false);

  const value = useMemo<PrivacyContextValue>(
    () => ({
      privacyMode,
      setPrivacyMode,
      togglePrivacyMode: () => setPrivacyMode((prev) => !prev),
      privacyClass: privacyMode ? 'blur-[5px] select-none transition-[filter]' : 'transition-[filter]',
    }),
    [privacyMode],
  );

  return <PrivacyContext.Provider value={value}>{children}</PrivacyContext.Provider>;
}

export function usePrivacy(): PrivacyContextValue {
  const ctx = useContext(PrivacyContext);
  if (!ctx) {
    throw new Error('usePrivacy must be used within PrivacyProvider');
  }
  return ctx;
}
