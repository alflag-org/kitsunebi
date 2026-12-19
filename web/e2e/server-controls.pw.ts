import { test, expect, type Page, type Route } from '@playwright/test';

const unit = 'smoke-server';
const sessionId = '00000000-0000-4000-8000-0000000000a4';
const operationId = '00000000-0000-4000-8000-0000000000a5';
const planId = '00000000-0000-4000-8000-0000000000a6';
const persistedPlanHash = 'b'.repeat(64);

type CapturedRequest = { method: string; url: string; headers: Record<string, string>; body?: unknown };

async function json(route: Route, value: unknown, status = 200): Promise<void> {
  await route.fulfill({ status, json: value });
}

async function installMock(page: Page) {
  const requests: { method: string; url: string }[] = [];
  page.on('request', (request) => {
    const url = new URL(request.url()).pathname;
    if (url.startsWith('/api/v1/')) requests.push({ method: request.method(), url });
  });
  await page.route('**/api/v1/**', (route) => {
    const url = new URL(route.request().url()).pathname;
    if (url === '/api/v1/session') return json(route, { csrf_token: 'csrf-e2e' });
    if (url === '/api/v1/execution-units') return json(route, [{ id: unit, name: 'Smoke server' }]);
    if (url === '/api/v1/execution-units/' + unit + '/files') return json(route, [
      { path: 'secret.properties', size: 6, is_directory: false, classification: 'mutable_config' },
      { path: 'credentials.toml', size: 1, is_directory: false, classification: 'secret' }
    ]);
    if (url === '/api/v1/execution-units/' + unit + '/files/read') return json(route, {
      path: 'secret.properties', content_type: 'application/vnd.kitsunebi.file-metadata',
      content: Array.from(Buffer.from('private-metadata-sentinel'))
    });
    return json(route, { error: 'not found' }, 404);
  });
  return requests;
}

test('protected files never expose content, including responses reclassified by the controller', async ({ page }) => {
  const requests = await installMock(page);
  await page.goto('/files?unit=' + unit);
  await page.getByRole('link', { name: 'credentials.toml' }).click();
  await expect(page.getByText('File contents are protected.')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Compare with baseline' })).toHaveCount(0);
  expect(requests.filter((entry) => entry.url.endsWith('/files/read'))).toHaveLength(0);
  await page.goBack();
  await page.getByRole('link', { name: 'secret.properties' }).click();
  await expect.poll(() => requests.filter((entry) => entry.url.endsWith('/files/read')).length).toBe(1);
  await expect(page.getByText('File contents are protected.')).toBeVisible();
  await expect(page.getByRole('textbox', { name: 'File content' })).toHaveCount(0);
  await expect(page.locator('main')).not.toContainText('private-metadata-sentinel');
  await expect(page.getByRole('button', { name: 'Download' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Compare with baseline' })).toHaveCount(0);
  expect(requests.every((entry) => entry.method === 'GET')).toBe(true);
});

test('downloads only complete attachments and clears stale content after reclassification', async ({ page }) => {
  await installMock(page);
  const path = 'server.properties';
  const downloads: string[] = [];
  page.on('download', download => downloads.push(download.suggestedFilename()));
  await page.route('**/api/v1/execution-units/*/files?**', route => json(route, [{ path, size: 1, is_directory: false, classification: 'managed' }]));
  await page.route('**/files/read?**', route => json(route, { path, content_type: 'application/octet-stream', content: [65] }));
  await page.route('**/files/diff?**', route => json(route, { path, before_digest: 'abc', changed: false }));
  const endpoint = '**/files/download?**';
  const headers = { 'content-disposition': 'attachment; filename="server.properties"' };
  await page.route(endpoint, route => route.fulfill({ contentType: 'text/html', body: '<html>Sign in</html>' }));
  await page.goto('/files?unit=' + unit + '&file=' + path);
  const button = page.getByRole('button', { name: 'Download' });
  await button.click();
  await expect(page.getByRole('alert')).toContainText('did not return a file attachment');

  await page.route(endpoint, route => route.fulfill({ headers, contentType: 'application/octet-stream', body: 'A' }));
  await button.click();
  await expect.poll(() => downloads).toEqual([path]);
  await expect(page.getByRole('alert')).toHaveCount(0);
  await page.route(endpoint, route => route.fulfill({ status: 204, headers }));
  await button.click();
  await expect(page.getByRole('alert')).toContainText('did not return a file attachment');
  await page.getByRole('button', { name: 'Compare with baseline' }).click();
  await expect(page.getByText('Matches baseline.')).toBeVisible();

  await page.route(endpoint, route => route.fulfill({ headers, contentType: 'application/vnd.kitsunebi.file-metadata', body: 'digest=abc' }));
  await button.click();
  await expect(page.getByText('File contents are protected.')).toBeVisible();
  await expect(page.getByText('Matches baseline.')).toHaveCount(0);
  await expect(page.getByRole('textbox', { name: 'File content' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Compare with baseline' })).toHaveCount(0);
  await expect(button).toHaveCount(0);
  expect(downloads).toEqual([path]);
});

test('folder and file URLs restore the correct server and content without staging changes', async ({ page }) => {
  const requests = await installMock(page);
  const reads: string[] = [];
  await page.route('**/api/v1/execution-units/*/files?**', (route) => {
    const folder = new URL(route.request().url()).searchParams.get('path');
    return json(route, folder === 'plugins'
      ? [{ path: 'plugins/config.toml', size: 7, is_directory: false, classification: 'mutable_config' }]
      : [{ path: 'plugins', is_directory: true }]);
  });
  await page.route('**/api/v1/execution-units/*/files/read?**', (route) => {
    const url = new URL(route.request().url());
    reads.push(url.pathname + '?' + url.searchParams.toString());
    return json(route, { path: 'plugins/config.toml', content_type: 'text/plain', content: Array.from(Buffer.from('limit=2')) });
  });
  await page.goto('/files?unit=' + unit);
  await page.getByRole('link', { name: 'plugins/', exact: true }).click();
  await page.getByRole('link', { name: 'config.toml', exact: true }).click();
  const content = page.getByRole('textbox', { name: 'File content' });
  await expect(content).toHaveValue('limit=2');
  await expect(content).toHaveAttribute('readonly', '');
  const selected = new URL(page.url());
  expect(selected.searchParams.get('unit')).toBe(unit);
  expect(selected.searchParams.get('directory')).toBe('plugins');
  expect(selected.searchParams.get('file')).toBe('plugins/config.toml');
  await page.reload();
  await expect(content).toHaveValue('limit=2');
  await page.goBack();
  await expect(page.getByRole('link', { name: 'config.toml', exact: true })).toBeVisible();
  await expect(content).toHaveCount(0);
  await page.goBack();
  await expect(page.getByRole('link', { name: 'plugins/', exact: true })).toBeVisible();
  await page.goto('/files?unit=' + unit + '&file=unlisted.properties');
  await expect(page.getByText(/file.*not.*listed|file unavailable|file.*not found/i)).toBeVisible();
  expect(reads).toHaveLength(2);
  expect(reads.every((path) => path.startsWith('/api/v1/execution-units/' + unit + '/files/read?'))).toBe(true);
  expect(requests.every((entry) => entry.method === 'GET')).toBe(true);
});

async function installRoutine(page: Page, status = 200) {
  const requests = await installMock(page);
  const calls: CapturedRequest[] = [];
  const preparations: string[] = [];
  await page.route('**/lifecycle/prepare', async (route) => {
    preparations.push(new URL(route.request().url()).pathname);
    expect(route.request().postDataJSON()).toEqual({ action: 'restart' });
    return json(route, { session_id: sessionId, plan_id: planId, plan_hash: persistedPlanHash, expires_at: Math.floor(Date.now() / 1000) + 300, target_name: 'Smoke server', running: true, action: 'restart', impact: 'Connected players will be disconnected.' });
  });
  await page.route('**/execute-lifecycle', async (route) => {
    calls.push({ method: 'POST', url: route.request().url(), headers: route.request().headers(), body: route.request().postDataJSON() });
    await new Promise((resolve) => setTimeout(resolve, 150));
    return status === 200 ? json(route, { id: operationId, status: 'accepted' }) : json(route, { error: status === 409 ? 'conflict' : 'backend_unavailable' }, status);
  });
  await page.goto('/execution-units?unit=' + unit);
  await expect(page.getByRole('button', { name: 'Restart', exact: true })).toBeVisible();
  expect(requests.every((entry) => entry.method === 'GET')).toBe(true);
  return { calls, preparations };
}

test('routine restart confirms the named target without internal inputs and prevents duplicate submission', async ({ page }) => {
  const { calls, preparations } = await installRoutine(page);
  await expect(page.locator('input')).toHaveCount(0);
  await page.getByRole('button', { name: 'Restart', exact: true }).click();
  await expect(page.getByText(/Connected players will be disconnected/)).toBeVisible();
  await page.getByRole('button', { name: 'Confirm restart' }).dblclick();
  await expect(page.getByRole('status')).toContainText('Operation accepted.');
  expect(calls).toHaveLength(1);
  expect(preparations).toEqual(['/api/v1/execution-units/' + unit + '/lifecycle/prepare']);
  expect(new URL(calls[0].url).pathname).toBe('/api/v1/change-sessions/' + sessionId + '/execute-lifecycle');
  expect(calls[0].body).toEqual({ plan_id: planId, plan_hash: persistedPlanHash });
  await expect(page.locator('a[href^="/operations"]')).toHaveCount(0);
  await expect(page.locator('main')).not.toContainText(operationId);
  expect(calls[0].headers['x-csrf-token']).toBe('csrf-e2e');
});

for (const status of [409, 502]) {
  test(`routine failure ${status} does not report completion or prepare a replacement`, async ({ page }) => {
    const { calls, preparations } = await installRoutine(page, status);
    await page.getByRole('button', { name: 'Restart', exact: true }).click();
    await page.getByRole('button', { name: 'Confirm restart' }).click();
    await expect(page.getByRole('alert')).toBeVisible();
    await expect(page.getByRole('alert')).not.toContainText(/operation history|backup|change session/i);
    await expect(page.getByText('Operation accepted.')).toHaveCount(0);
    expect(calls).toHaveLength(1);
    expect(preparations).toHaveLength(1);
  });
}

test('each power control reviews the requested action on the selected server', async ({ page }) => {
  const requests = await installMock(page);
  await page.route('**/api/v1/execution-units/' + unit + '/lifecycle/prepare', (route) => {
    const { action } = route.request().postDataJSON();
    return json(route, {
      session_id: sessionId, plan_id: planId, plan_hash: persistedPlanHash,
      expires_at: Math.floor(Date.now() / 1000) + 300, target_name: 'Smoke server',
      running: action !== 'start', action, impact: ''
    });
  });
  await page.goto('/execution-units?unit=' + unit);
  for (const action of ['Start', 'Stop']) {
    await page.getByRole('button', { name: action, exact: true }).click();
    await expect(page.getByRole('heading', { name: action + ' Smoke server?' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Confirm ' + action.toLowerCase() })).toBeEnabled();
    await page.getByRole('button', { name: 'Cancel' }).click();
  }
  expect(requests.some((entry) => entry.url.endsWith('/execute-lifecycle'))).toBe(false);
});

test('a renamed target needs a fresh review', async ({ page }) => {
  await installMock(page);
  await page.route('**/lifecycle/prepare', route => json(route, {
    session_id: sessionId, plan_id: planId, plan_hash: persistedPlanHash,
    expires_at: Math.floor(Date.now() / 1000) + 300, target_name: 'Different server',
    running: true, action: 'restart', impact: 'Connected players will be disconnected.'
  }));
  await page.goto('/execution-units?unit=' + unit);
  await page.getByRole('button', { name: 'Restart', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('did not confirm');
  await expect(page.getByRole('button', { name: 'Confirm restart' })).toHaveCount(0);
});

test('routine permission denial stops before confirmation', async ({ page }) => {
  await installRoutine(page);
  await page.route('**/lifecycle/prepare', (route) => json(route, { error: 'forbidden' }, 403));
  await page.getByRole('button', { name: 'Restart', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText(/permission/i);
  await expect(page.getByRole('button', { name: 'Confirm restart' })).toHaveCount(0);
});

test('listing accepts missing digests without reading every file', async ({ page }) => {
  const requests = await installMock(page);
  await page.route('**/api/v1/execution-units/*/files?**', (route) => json(route, [{ path: 'server.properties', size: 0, digest: null, is_directory: false, classification: 'mutable_config' }]));
  await page.goto('/files?unit=' + unit);
  await expect(page.getByRole('link', { name: /server\.properties/ })).toBeVisible();
  await expect(page.getByText(/digest not fetched/)).toHaveCount(0);
  expect(requests.filter((value) => /\/(read|download)$/.test(value.url))).toHaveLength(0);
  await page.getByRole('link', { name: /server.properties/ }).click();
  await expect.poll(() => requests.filter((value) => value.url.endsWith('/read')).length).toBe(1);
});
