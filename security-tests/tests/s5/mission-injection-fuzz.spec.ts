import { test, expect, USERS, knownVulnerability } from '../../lib/fixtures';

// QualiAdept · Security Testing (OWASP) · Sesiunea 5 – soluția de referință a misiunii practice
// Fuzzing de DETECȚIE, table-driven, pe toți parametrii lui /transactions, pe /customers/search și pe /exports.
// Regulile (oracolul) descriu comportamentul SECURIZAT: niciun 5xx, niciun mesaj de bază de date, niciun rând de la alt tenant,
// niciun operator NoSQL acceptat, nicio întârziere controlată de input. ⚖️ Doar pe laboratorul FinPulse local.

const SQL_PROBES = ["'", "''", '"', "x' OR '1'='1", '1 AND 1=1', '(SELECT 1)', '-1', 'abc', '%', '\\'];
const PARAMS = ['search', 'status', 'sort', 'order', 'page', 'limit'] as const;
const DB_ERROR = /SQLITE|SQL syntax|ORA-\d+|PG::|psql|unrecognized token|no such column/i;

test.describe('S5 · misiune: fuzzing de detecție pentru injecții', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  for (const param of PARAMS) {
    test(`/transactions?${param}=… nu produce 5xx, erori SQL sau date cross-tenant`, async ({ lab, request, labMode }) => {
      knownVulnerability(labMode, `A03 SQL injection via ${param}`);
      const headers = await lab.as(USERS.alice);
      for (const probe of SQL_PROBES) {
        const r = await request.get('/api/v1/transactions', { headers, params: { [param]: probe } });
        const text = await r.text();
        expect(r.status(), `${param}=${probe}`).toBeLessThan(500);
        expect(text, `${param}=${probe}`).not.toMatch(DB_ERROR);
        if (r.status() === 200) {
          for (const t of JSON.parse(text).items) expect(t.tenantId, `${param}=${probe}`).toBe('t-alpha');
        }
      }
    });
  }

  test('/customers/search respinge orice valoare care nu este string (operatori, liste, numere, câmpuri străine)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A03 NoSQL operator injection');
    const headers = await lab.as(USERS.alice);
    const bodies: unknown[] = [
      { email: { $ne: null } }, { email: { $gt: '' } }, { email: { $regex: '.*' } }, { email: { $in: ['billing@fabrikam.example'] } },
      { email: ['billing@contoso.example'] }, { email: 123 }, { tier: 'gold' }, { $or: [{}] },
    ];
    for (const data of bodies) {
      const r = await request.post('/api/v1/customers/search', { headers, data });
      expect(r.status(), JSON.stringify(data)).toBe(400);
      expect(await r.json()).toEqual({ error: 'bad_request', message: 'email must be a string' });
    }
  });

  test('/exports: o întârziere injectată (sleep) nu are efect și numele de fișier este validat', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A03 OS command injection (time-based detection)');
    const headers = await lab.as(USERS.alice);
    const t0 = Date.now();
    const r = await request.post('/api/v1/exports', { headers, data: { format: 'csv', filename: 'report; sleep 2 #' } });
    const ms = Date.now() - t0;
    expect(r.status()).toBe(400);
    expect(ms, 'răspunsul nu trebuie să aștepte comanda injectată').toBeLessThan(1500);
  });

  test('/exports: formatul este validat (argument injection prin --format)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A03 argument injection in format');
    const headers = await lab.as(USERS.alice);
    const r = await request.post('/api/v1/exports', { headers, data: { format: 'csv --out /exports/../x', filename: 'report' } });
    expect(r.status()).toBe(400);
    expect(await r.json()).toEqual({ error: 'bad_request', message: 'Invalid format' });
  });
});
