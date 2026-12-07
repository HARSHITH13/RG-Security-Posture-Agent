// Mock mode: `VITE_MOCK=true` or `npm run dev:mock` (Vite mode "mock").
export const isMockMode: boolean = import.meta.env.VITE_MOCK === 'true' || import.meta.env.MODE === 'mock';
