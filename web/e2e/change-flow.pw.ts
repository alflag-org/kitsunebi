import { test, expect, type Page, type Route } from '@playwright/test';

const service = '00000000-0000-4000-8000-0000000000a1';
const cluster = '00000000-0000-4000-8000-0000000000a2';
const binding = '00000000-0000-4000-8000-0000000000a3';
const sessionId = '00000000-0000-4000-8000-0000000000a4';
const planId = '00000000-0000-4000-8000-0000000000a6';
const operationId = '00000000-0000-4000-8000-0000000000a5';
const digest = 'a'.repeat(64);
const persistedPlanHash = 'b'.repeat(64);

type CapturedRequest = { method: string; url: string; headers: Record<string, string>; body?: unknown };
type MockState = { requests: CapturedRequest[]; sessionState: string; version: number; stalePlan: boolean; started: boolean };

async function json(route: Route, value: unknown, status = 200): Promise<void> {
  await route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(value) });
}

function installMock(page: Page, options: { stalePlan?: boolean; aborted?: boolean } = {}): MockState {
  const state: MockState = { requests: [], sessionState: options.aborted ? 'aborted' : 'editing', version: 1, stalePlan: options.stalePlan ?? false, started: false };
  void page.route('**/*', async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.pathname === '/health') return json(route, { status: 'healthy', capabilities: 'mock', backup_mutation: 'enabled' });
    if (!url.pathname.startsWith('/api/v1/')) return route.continue();

    const body = request.method() === 'POST' && request.headers()['content-type']?.includes('json') ? request.postDataJSON() : undefined;
    state.requests.push({ method: request.method(), url: url.pathname, headers: request.headers(), body });
    if (url.pathname === '/api/v1/session' && request.method() === 'POST') return json(route, { csrf_token: 'csrf-e2e' });
    if (url.pathname === '/api/v1/services') return json(route, [{ id: service, name: 'Smoke service', state: 'Active' }]);
    if (url.pathname === '/api/v1/clusters') return json(route, [{ id: cluster, name: 'Smoke cluster', service_id: service }]);
    if (url.pathname === '/api/v1/execution-units') return json(route, [{ id: binding, binding_id: binding, name: 'Smoke binding', service_id: service, cluster_id: cluster, observed_hash: digest }]);
    if (url.pathname === '/api/v1/operations') return json(route, options.aborted
      ? [{ id: operationId, plan_id: planId, session_id: sessionId, state: 'Failed' }]
      : []);
    if (url.pathname === '/api/v1/change-sessions' && request.method() === 'GET') return json(route, state.started || options.aborted ? [{ id: sessionId, target_cluster: cluster, state: state.sessionState, version: state.version }] : []);
    if (url.pathname === '/api/v1/change-sessions' && request.method() === 'POST') { state.started = true; return json(route, { id: sessionId, service_id: service, cluster_id: cluster, state: state.sessionState, version: state.version }); }
    if (url.pathname === `/api/v1/change-sessions/${sessionId}/staged-content`) return json(route, { digest, size: request.postDataBuffer()?.length ?? 0 });
    if (url.pathname === `/api/v1/change-sessions/${sessionId}/plan`) {
      if (state.stalePlan) return json(route, { message: 'stale session version' }, 412);
      return json(route, { plan_id: planId, plan_hash: persistedPlanHash, session_id: sessionId, state: 'planned' });
    }
    if (url.pathname === `/api/v1/change-sessions/${sessionId}/approve`) {
      state.sessionState = 'ready';
      return json(route, { plan_id: planId, plan_hash: persistedPlanHash, session_id: sessionId, state: state.sessionState });
    }
    if (url.pathname === `/api/v1/change-sessions/${sessionId}/apply`) {
      state.sessionState = 'verifying';
      return json(route, { id: operationId, status: 'applying', plan_hash: persistedPlanHash, request_id: 'req-apply' });
    }
    if (url.pathname === `/api/v1/change-sessions/${sessionId}/verify`) return json(route, { id: operationId, status: 'verified', plan_hash: persistedPlanHash, request_id: 'req-verify' });
    if (url.pathname === `/api/v1/change-sessions/${sessionId}/accept`) {
      state.sessionState = 'accepted';
      return json(route, { id: operationId, status: 'accepted', plan_hash: persistedPlanHash, request_id: 'req-accept' });
    }
    if (url.pathname === `/api/v1/change-sessions/${sessionId}/rollback`) {
      state.sessionState = 'rolled_back';
      return json(route, { id: operationId, status: 'rolledback', plan_hash: persistedPlanHash, request_id: 'req-rollback' });
    }
    if (url.pathname.includes('/files') && url.pathname.endsWith('/read')) return json(route, { path: 'secret.properties', content_type: 'application/vnd.kitsunebi.file-metadata', content: Array.from(Buffer.from('private-metadata-sentinel')) });
    if (url.pathname.includes('/files')) return json(route, [{ path: 'secret.properties', size: 6, digest, is_directory: false, classification: 'mutable_config' }, { path: 'credentials.toml', size: 1, digest, is_directory: false, classification: 'secret' }]);
    return json(route, []);
  });
  return state;
}

function request(state: MockState, suffix: string, method = 'POST'): CapturedRequest {
  const result = state.requests.find((entry) => entry.method === method && entry.url.endsWith(suffix));
  if (!result) throw new Error(`No captured ${method} ${suffix}`);
  return result;
}

async function openChangeSession(page: Page): Promise<void> {
  await page.goto('/change-sessions');
  await expect(page.getByRole('heading', { name: 'Change sessions' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Review operation' })).toHaveCount(0);
  await page.getByText('New session', { exact: true }).click();
  await page.getByLabel('Service').first().selectOption(service);
  await page.getByLabel('Cluster').first().selectOption(cluster);
  await page.getByRole('button', { name: 'Begin session', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Smoke cluster', exact: true })).toBeVisible();
}

test('stages a typed file plan through verified acceptance and protects classified files', async ({ page }) => {
  const state = installMock(page);
  await openChangeSession(page);
  await page.getByText('Edit plan', { exact: true }).click();
  await page.getByLabel('Step').selectOption('file_write');
  await page.getByLabel('Binding Id').selectOption(binding);
  await page.getByLabel('Path').fill('server.properties');
  await page.getByLabel('Expected Binding Hash').fill(digest);
  await page.getByLabel('Domain Revision').fill('1');
  await page.getByLabel('Classification').selectOption('mutable_config');
  await page.locator('input[type="file"]').first().setInputFiles({ name: 'server.properties', mimeType: 'text/plain', buffer: Buffer.from('motd=smoke\n') });
  await expect(page.getByText('Staged 11 bytes.')).toBeVisible();

  const staged = request(state, '/staged-content');
  expect(staged.headers['content-type']).toBe('application/octet-stream');
  expect(staged.headers['x-csrf-token']).toBe('csrf-e2e');
  expect(staged.headers['x-kitsunebi-classification']).toBe('mutable_config');
  expect(staged.headers['if-match']).toBe('"1"');
  expect(staged.headers['idempotency-key']).toMatch(/^[0-9a-f-]{36}$/);

  await page.getByRole('button', { name: 'Plan', exact: true }).click();
  await expect(page.getByText('Plan ready for approval.')).toBeVisible();
  const planned = request(state, '/plan');
  expect(planned.headers['if-match']).toBe('"1"');
  expect(planned.headers['x-csrf-token']).toBe('csrf-e2e');
  expect(planned.headers['x-request-hash']).toBe((planned.body as Record<string, unknown>).request_hash);
  expect((planned.body as Record<string, unknown>).request_hash).not.toBe(persistedPlanHash);
  const planPayload = ((planned.body as Record<string, unknown>).payload as Record<string, unknown>).value as Record<string, unknown>;
  expect((planned.body as Record<string, unknown>).expires_at).toBe(planPayload.expires_at);
  expect(planPayload.observed_state_hashes).toHaveLength(1);
  expect(await page.locator('main').innerText()).not.toContain(planId);
  expect(planPayload.steps).toEqual([{ action: { kind: 'file_write', value: expect.objectContaining({ content: { digest, size: 11 }, classification: 'mutable_config' }) } }]);

  await page.getByRole('button', { name: 'Approve', exact: true }).click();
  await expect(page.getByText('Plan approved.')).toBeVisible();
  const approved = request(state, '/approve');
  expect(approved.headers['x-request-hash']).toBe((approved.body as Record<string, unknown>).request_hash);
  expect(((approved.body as Record<string, unknown>).payload as Record<string, unknown>).value).toEqual(expect.objectContaining({ plan_hash: persistedPlanHash }));
  expect((approved.body as Record<string, unknown>).request_hash).not.toBe(persistedPlanHash);
  expect(approved.headers['if-match']).toBe(persistedPlanHash);
  await page.getByRole('button', { name: 'Apply', exact: true }).click();
  await expect(page.getByText('Operation status: applying.')).toBeVisible();
  const applied = request(state, '/apply');
  expect(applied.headers['x-request-hash']).toBe((applied.body as Record<string, unknown>).request_hash);
  expect(applied.headers['if-match']).toBe(persistedPlanHash);
  await page.getByRole('button', { name: 'Verify', exact: true }).click();
  await expect(page.getByText('Operation status: verified.')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Accept', exact: true })).toBeEnabled();
  await page.getByRole('button', { name: 'Accept', exact: true }).click();
  await expect(page.getByText('Operation status: accepted.')).toBeVisible();

  await page.getByRole('link', { name: 'Files', exact: true }).click();
  await page.getByRole('button', { name: 'Browse', exact: true }).click();
  await page.getByRole('button', { name: /credentials\.toml/ }).click();
  await expect(page.getByText('File contents are protected.')).toBeVisible();
  expect(state.requests.filter((entry) => entry.url.endsWith('/files/read'))).toHaveLength(0);
  await page.getByRole('button', { name: /secret\.properties/ }).click();
  await expect.poll(() => state.requests.filter((entry) => entry.url.endsWith('/files/read')).length).toBe(1);
  await expect(page.getByText('File contents are protected.')).toBeVisible();
  await expect(page.getByRole('textbox', { name: 'File content' })).toHaveCount(0);
  expect(await page.locator('main').innerText()).not.toContain('private-metadata-sentinel');
  await expect(page.getByRole('button', { name: 'Download' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Stage in Change Session', disabled: false })).toHaveCount(0);
});

test('stages a file only for the selected editing session and matching execution target', async ({ page }) => {
  const state = installMock(page);
  const anotherBinding = '00000000-0000-4000-8000-0000000000b3';
  const outsideCluster = '00000000-0000-4000-8000-0000000000b2';
  const records = [
    { id: binding, name: 'Smoke binding', service_id: service, cluster_id: cluster },
    { id: anotherBinding, name: 'Other binding', service_id: service, cluster_id: outsideCluster }
  ];
  await page.route('**/api/v1/execution-units', (route) => json(route, records));
  await page.route('**/files?**', (route) => json(route, [
    { path: 'server.properties', size: 6, is_directory: false, classification: 'mutable_config' }
  ]));
  await page.route('**/files/read?**', (route) => json(route, {
    path: 'server.properties', content_type: 'text/plain', content: Array.from(Buffer.from('motd=A'))
  }));
  await openChangeSession(page);
  await page.getByRole('link', { name: 'Files', exact: true }).click();
  const target = page.getByRole('combobox', { name: 'Execution Unit' });
  await target.selectOption(anotherBinding);
  await page.getByRole('button', { name: 'Browse', exact: true }).click();
  await page.getByRole('button', { name: /server\.properties/ }).click();
  await expect(page.getByRole('textbox', { name: 'File content' })).toHaveValue('motd=A');
  await expect(page.getByRole('button', { name: 'Stage in Change Session', disabled: false })).toHaveCount(0);

  await target.selectOption(binding);
  await page.getByRole('button', { name: 'Browse', exact: true }).click();
  await page.getByRole('button', { name: /server\.properties/ }).click();
  await page.getByRole('textbox', { name: 'File content' }).fill('motd=B');
  await page.getByRole('button', { name: 'Stage in Change Session', exact: true }).first().click();
  await expect.poll(() => state.requests.filter((entry) => entry.url.endsWith('/staged-content')).length).toBe(1);
  const staged = request(state, '/staged-content');
  expect(staged.url).toBe(`/api/v1/change-sessions/${sessionId}/staged-content`);
  expect(staged.headers['if-match']).toBe('"1"');
  expect(staged.headers['x-csrf-token']).toBe('csrf-e2e');
  expect(staged.headers['x-kitsunebi-classification']).toBe('mutable_config');
});

test('does not advance after a stale plan response', async ({ page }) => {
  const state = installMock(page, { stalePlan: true });
  await openChangeSession(page);
  await page.getByText('Edit plan', { exact: true }).click();
  await page.getByLabel('Step').selectOption('execution_lifecycle');
  await page.getByLabel('Binding Id').selectOption(binding);
  await page.getByLabel('Expected Binding Hash').fill(digest);
  await page.getByLabel('Expected State Hash').fill(digest);
  await page.getByRole('button', { name: 'Plan', exact: true }).click();
  await expect(page.getByRole('alert').getByText('The session changed. Reload it before planning again.')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Approve', exact: true })).toHaveCount(0);
  expect(state.requests.filter((entry) => entry.url.endsWith('/approve'))).toHaveLength(0);
  const beforeReload = state.requests.length;
  await page.getByRole('button', { name: 'Reload session' }).click();
  await expect(page.getByRole('button', { name: 'Reload session' })).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Smoke cluster', exact: true })).toBeVisible();
  const reloaded = state.requests.slice(beforeReload);
  expect(reloaded.some((entry) => entry.url === '/api/v1/change-sessions')).toBe(true);
  expect(reloaded.every((entry) => entry.method === 'GET')).toBe(true);
});

test('allows explicit rollback for an aborted session with persisted operation evidence', async ({ page }) => {
  const state = installMock(page, { aborted: true });
  await page.goto('/change-sessions');
  const row = page.getByRole('button', { name: /Smoke cluster/ });
  await expect(row).toBeVisible();
  expect(state.requests.filter((entry) => entry.url === '/api/v1/operations')).toHaveLength(0);
  await row.click();
  await expect(page.getByRole('heading', { name: 'Smoke cluster', exact: true })).toBeVisible();
  const visible = await page.locator('main').innerText();
  expect(visible).not.toContain(operationId);
  expect(visible).not.toContain(sessionId);
  await expect(page.getByRole('button', { name: 'Apply', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Rollback', exact: true })).toBeDisabled();
  await page.getByLabel('Rollback reason').fill('Restore the retained inverse evidence.');
  await expect(page.getByRole('button', { name: 'Rollback', exact: true })).toBeEnabled();
  await page.getByRole('button', { name: 'Rollback', exact: true }).click();
  await expect(page.getByText('Operation status: rolled back.')).toBeVisible();
  const rollback = request(state, '/rollback');
  const payload = ((rollback.body as Record<string, unknown>).payload as Record<string, unknown>).value as Record<string, unknown>;
  expect(state.requests.filter((entry) => entry.method === 'GET' && entry.url === '/api/v1/operations')).not.toHaveLength(0);
  expect(payload).toEqual(expect.objectContaining({ operation_id: operationId, reason: 'Restore the retained inverse evidence.' }));
  expect(state.requests.filter((entry) => entry.url.endsWith('/apply'))).toHaveLength(0);
});

async function installRoutine(page: Page, status = 200) {
  const state = installMock(page);
  const calls: CapturedRequest[] = [];
  await page.route('**/lifecycle/prepare', async (route) => {
    expect(route.request().postDataJSON()).toEqual({ action: 'restart' });
    return json(route, { session_id: sessionId, plan_id: planId, plan_hash: persistedPlanHash, expires_at: Math.floor(Date.now() / 1000) + 300, target_name: 'Smoke binding', running: true, action: 'restart', impact: 'Connected players will be disconnected.' });
  });
  await page.route('**/execute-lifecycle', async (route) => {
    calls.push({ method: 'POST', url: route.request().url(), headers: route.request().headers(), body: route.request().postDataJSON() });
    await new Promise((resolve) => setTimeout(resolve, 150));
    return status === 200 ? json(route, { id: operationId, status: 'accepted' }) : json(route, { error: status === 409 ? 'conflict' : 'backend_unavailable' }, status);
  });
  await page.goto('/execution-units');
  await page.getByLabel('Target', { exact: true }).selectOption(binding);
  return { state, calls };
}

test('routine restart confirms the named target without internal inputs and prevents duplicate submission', async ({ page }) => {
  const { calls } = await installRoutine(page);
  await expect(page.locator('input')).toHaveCount(0);
  await page.getByRole('button', { name: 'Review operation' }).click();
  await expect(page.getByText(/Connected players will be disconnected/)).toBeVisible();
  await page.getByRole('button', { name: 'Confirm restart' }).dblclick();
  await expect(page.getByRole('status')).toContainText('completed and verified');
  expect(calls).toHaveLength(1);
  expect(calls[0].body).toEqual({ plan_id: planId, plan_hash: persistedPlanHash });
  expect(calls[0].headers['x-csrf-token']).toBe('csrf-e2e');
});

for (const status of [409, 502]) {
  test(`routine failure ${status} does not report completion or prepare a replacement`, async ({ page }) => {
    const { calls } = await installRoutine(page, status);
    await page.getByRole('button', { name: 'Review operation' }).click();
    await page.getByRole('button', { name: 'Confirm restart' }).click();
    await expect(page.getByRole('alert')).toContainText(/operation history/);
    await expect(page.getByText('Operation completed and verified.')).toHaveCount(0);
    expect(calls).toHaveLength(1);
  });
}

test('routine permission denial stops before confirmation', async ({ page }) => {
  await installRoutine(page);
  await page.route('**/lifecycle/prepare', (route) => json(route, { error: 'forbidden' }, 403));
  await page.getByRole('button', { name: 'Review operation' }).click();
  await expect(page.getByRole('alert')).toContainText(/permission/i);
  await expect(page.getByRole('button', { name: 'Confirm restart' })).toHaveCount(0);
});

test('listing accepts missing digests without reading every file', async ({ page }) => {
  const state = installMock(page);
  await page.route('**/files?**', (route) => json(route, [{ path: 'server.properties', size: 0, digest: null, is_directory: false, classification: 'mutable_config' }]));
  await page.goto('/files');
  await page.getByRole('combobox', { name: 'Execution Unit', exact: true }).selectOption(binding);
  await page.getByRole('button', { name: 'Browse', exact: true }).click();
  await expect(page.getByRole('button', { name: /server\.properties/ })).toBeVisible();
  await expect(page.getByText(/digest not fetched/)).toHaveCount(0);
  expect(state.requests.filter((value) => /\/(read|download)$/.test(value.url))).toHaveLength(0);
  await page.getByRole('button', { name: /server.properties/ }).click();
  await expect.poll(() => state.requests.filter((value) => value.url.endsWith('/read')).length).toBe(1);
});
