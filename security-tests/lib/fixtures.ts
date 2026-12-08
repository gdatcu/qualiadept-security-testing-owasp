import { test as base, expect, type APIRequestContext, type APIResponse } from '@playwright/test';
import { createHmac } from 'node:crypto';

export type LabMode = 'secure' | 'vulnerable';
export type LabOptions = { labMode: LabMode };

export type LabUser = { id: number; email: string; password: string; tenantId: string; role: 'viewer' | 'analyst' | 'admin' };

export const USERS = {
  alice: { id: 1001, email: 'alice@alpha.finpulse.test', password: 'Alpha#2026', tenantId: 't-alpha', role: 'analyst' },
  admin: { id: 1002, email: 'admin@alpha.finpulse.test', password: 'Admin#2026', tenantId: 't-alpha', role: 'admin' },
  vera: { id: 1003, email: 'vera@alpha.finpulse.test', password: 'Viewer#2026', tenantId: 't-alpha', role: 'viewer' },
  bob: { id: 2001, email: 'bob@beta.finpulse.test', password: 'Beta#2026', tenantId: 't-beta', role: 'analyst' },
} satisfies Record<string, LabUser>;

export const IDS = {
  reportAlpha: 1043401,
  reportBeta: 1043402,
  reportAlphaConfidential: 1043405,
  invoiceAlpha: '3f9a6c2e-1b7d-4e8a-9c21-5d0e7f4a1b01',
  invoiceBeta: 'b7e1d9a4-6c3f-4f2b-8e5a-0a9c3d7e2f11',
  orderAlpha: 5001,
  orderBeta: 5002,
};

export class Lab {
  constructor(public readonly request: APIRequestContext) {}

  async reset(): Promise<void> {
    const r = await this.request.post('/__lab/reset');
    expect(r.status(), 'POST /__lab/reset').toBe(200);
  }

  async loginResponse(email: string, password: string): Promise<APIResponse> {
    return this.request.post('/api/v1/auth/login', { data: { email, password } });
  }

  async login(user: { email: string; password: string }): Promise<string> {
    const r = await this.loginResponse(user.email, user.password);
    expect(r.status(), `login ${user.email}: ${await r.text()}`).toBe(200);
    const body = await r.json();
    return body.token as string;
  }

  /** Logs in and returns Authorization headers. */
  async as(user: { email: string; password: string }): Promise<Record<string, string>> {
    return bearer(await this.login(user));
  }
}

export const bearer = (token: string): Record<string, string> => ({ Authorization: `Bearer ${token}` });

export const test = base.extend<LabOptions & { lab: Lab }>({
  labMode: ['secure', { option: true }],
  lab: async ({ request }, use) => {
    await use(new Lab(request));
  },
});
export { expect };

/**
 * Marks the running test as an EXPECTED failure in the vulnerable project.
 * The assertions always describe the SECURE behaviour; in vulnerable mode they must fail (= the finding is present).
 */
export function knownVulnerability(labMode: LabMode, id: string): void {
  test.fail(labMode === 'vulnerable', `Known vulnerability in FinPulse vulnerable mode: ${id}`);
}

const b64url = (input: string | Buffer): string => Buffer.from(input).toString('base64url');

/** Builds a JWT by hand (for negative tests: alg=none, weak secret, forged claims). */
export function forgeJwt(payload: Record<string, unknown>, alg: 'none' | 'HS256', secret = 'secret'): string {
  const header = b64url(JSON.stringify({ alg, typ: 'JWT' }));
  const body = b64url(JSON.stringify(payload));
  if (alg === 'none') return `${header}.${body}.`;
  const sig = createHmac('sha256', secret).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

export const nowSeconds = (): number => Math.floor(Date.now() / 1000);

export function setCookies(r: APIResponse): string[] {
  return r.headersArray().filter((h) => h.name.toLowerCase() === 'set-cookie').map((h) => h.value);
}

/** 1x1 transparent PNG. */
export const PNG_1PX = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
  'base64',
);
