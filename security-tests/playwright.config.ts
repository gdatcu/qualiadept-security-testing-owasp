import { defineConfig } from '@playwright/test';
import type { LabOptions } from './lib/fixtures';

/**
 * Two projects, same tests:
 *  - secure     → FinPulse in FINPULSE_MODE=secure   (default http://localhost:3001) – everything must be GREEN (security gate)
 *  - vulnerable → FinPulse in FINPULSE_MODE=vulnerable (default http://localhost:3000) – tests that detect a known
 *                 vulnerability are marked with test.fail(), so the run is green while documenting each finding.
 */
export default defineConfig<LabOptions>({
  testDir: './tests',
  fullyParallel: false,
  workers: 1, // tests share one lab instance and call POST /__lab/reset
  retries: 0,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  forbidOnly: !!process.env.CI,
  reporter: [
    ['list'],
    ['html', { open: 'never', outputFolder: 'playwright-report' }],
    ['junit', { outputFile: 'results/junit.xml' }],
    ['json', { outputFile: 'results/results.json' }],
  ],
  use: {
    trace: 'retain-on-failure',
    extraHTTPHeaders: { 'X-Test-Suite': 'qualiadept-security-tests' },
  },
  projects: [
    { name: 'secure', use: { baseURL: process.env.SECURE_URL ?? 'http://localhost:3001', labMode: 'secure', browserName: 'chromium' } },
    { name: 'vulnerable', use: { baseURL: process.env.VULN_URL ?? 'http://localhost:3000', labMode: 'vulnerable', browserName: 'chromium' } },
  ],
});
