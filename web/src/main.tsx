import React from 'react';
import ReactDOM from 'react-dom/client';
import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { I18nProvider } from './i18n/I18nContext';
import { ThemeProvider } from './theme/ThemeContext';
import { ApiError, localizedErrorMessage } from './lib/api';
import { emitErrorToast } from './lib/clipboard';
import App from './App';
import '@fontsource-variable/inter';
import '@fontsource-variable/jetbrains-mono';
import './index.css';

function surfaceError(error: unknown) {
  if (error instanceof ApiError && error.status === 401) return;
  if (error instanceof ApiError && error.message.trim()) {
    emitErrorToast(localizedErrorMessage(error, error.message));
    return;
  }
  let lang = 'en';
  try {
    lang = window.localStorage.getItem('mixgate_lang') || 'en';
  } catch {
    lang = 'en';
  }
  emitErrorToast(
    lang === 'fa'
      ? 'عملیات ناموفق بود. لطفاً دوباره تلاش کنید.'
      : 'Operation failed. Please try again.',
  );
}

const queryClient = new QueryClient({
  queryCache: new QueryCache({
    onError: (error, query) => {
      if (query.meta?.silentError) return;
      surfaceError(error);
    },
  }),
  mutationCache: new MutationCache({
    onError: (error, _variables, _context, mutation) => {
      if (mutation.options.onError) return;
      if (mutation.meta?.silentError) return;
      surfaceError(error);
    },
  }),
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      staleTime: 10000,
    },
  },
});

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ThemeProvider>
      <I18nProvider>
          <QueryClientProvider client={queryClient}>
            <App />
          </QueryClientProvider>
        </I18nProvider>
    </ThemeProvider>
  </React.StrictMode>,
);
