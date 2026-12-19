import { defineConfig, devices } from '@playwright/test';

const port = Number(process.env.KITSUNEBI_E2E_PORT ?? 4173);
const localURL = `http://127.0.0.1:${port}`;

export default defineConfig({
  testDir: './e2e',
  testMatch: '**/*.pw.ts',
  timeout: 90_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  reporter: process.env.CI ? [['github'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: process.env.KITSUNEBI_E2E_URL ?? localURL,
    channel: process.env.KITSUNEBI_E2E_CHROMIUM_EXECUTABLE ? undefined : 'chrome',
    launchOptions: { executablePath: process.env.KITSUNEBI_E2E_CHROMIUM_EXECUTABLE },
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    ...devices['Desktop Chrome']
  },
  webServer: {
    command: `npm run dev -- --host 127.0.0.1 --port ${port} --strictPort`,
    url: localURL,
    reuseExistingServer: false,
    timeout: 120_000
  }
});
