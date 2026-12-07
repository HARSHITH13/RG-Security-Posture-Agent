import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
// iX theme, foundation and component styles, bundled locally (no CDN / external fonts).
import '@siemens/ix/dist/siemens-ix/siemens-ix-reset.css';
import '@siemens/ix/dist/siemens-ix/siemens-ix.css';
import './theme/rgsec-theme.css';
import './styles.css';
import { App } from './App';

async function enableMocking() {
  // Inline env check (not isMockMode) so the bundler can drop the mock chunk from production builds.
  if (import.meta.env.VITE_MOCK !== 'true' && import.meta.env.MODE !== 'mock') return;
  const { worker } = await import('./mocks/browser');
  await worker.start({ onUnhandledRequest: 'bypass', quiet: true });
}

const queryClient = new QueryClient({
  defaultOptions: { queries: { staleTime: 30_000, refetchOnWindowFocus: false } },
});

void enableMocking().then(() => {
  const root = document.getElementById('root');
  if (!root) return;
  createRoot(root).render(
    <StrictMode>
      <QueryClientProvider client={queryClient}>
        <App />
      </QueryClientProvider>
    </StrictMode>,
  );
});
