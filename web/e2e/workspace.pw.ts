import { expect, test, type Page } from '@playwright/test';

const servers = [
  { id: 'u1', name: 'Survival / main', service_id: 'private-service', node_id: 'private-node' },
  { id: 'u2', name: 'Creative / build', service_id: 'private-service', node_id: 'private-node' }
];

async function install(page: Page) {
  const requests: string[] = [];
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname;
    if (path === '/health' || path.startsWith('/api/v1/')) requests.push(`${request.method()} ${path}`);
  });
  await page.route('**/api/v1/**', (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/v1/execution-units') return route.fulfill({ json: servers });
    if (path === '/api/v1/session') return route.fulfill({ json: { csrf_token: 'test' } });
    if (path.endsWith('/files')) return route.fulfill({ json: [] });
    return route.fulfill({ status: 404, json: { error: 'missing' } });
  });
  return requests;
}

test('opens a named server directly and preserves the target across tabs, reload and Back', async ({ page }) => {
  const requests = await install(page);
  await page.goto('/');
  const creative = page.getByRole('link', { name: 'Creative / build' });
  await expect(creative).toHaveAttribute('href', '/execution-units?unit=u2');
  expect(requests).toEqual(['GET /api/v1/execution-units']);
  await expect(page.getByRole('button', { name: 'Refresh', exact: true })).toHaveCount(0);
  await expect(page.getByText('Active changes', { exact: true })).toHaveCount(0);
  await expect(page.locator('main')).not.toContainText('private-');
  await creative.click();
  await expect(page.getByRole('button', { name: 'Restart', exact: true })).toBeVisible();
  await expect(page.getByRole('link', { name: /Servers$/ })).toHaveAttribute('href', '/');
  await page.locator('a[href="/console?unit=u2"]').click();
  await expect(page.getByRole('button', { name: 'Connect', exact: true })).toBeVisible();
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Creative / build' })).toBeVisible();
  await page.locator('a[href="/files?unit=u2"]').click();
  await expect.poll(() => requests.includes('GET /api/v1/execution-units/u2/files')).toBe(true);
  await page.goBack();
  await expect(page).toHaveURL(/\/console\?unit=u2$/);
  await expect(page.getByRole('button', { name: 'Connect', exact: true })).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(/\/execution-units\?unit=u2$/);
  expect(requests.every((entry) => entry.startsWith('GET '))).toBe(true);
  expect(requests.some((entry) => entry.includes('/u1/'))).toBe(false);
});

test('keeps identically named servers distinct through filtering and power confirmation', async ({ page }) => {
  const requests = await install(page);
  const name = 'Survival / main';
  await page.route('**/api/v1/execution-units', route => route.fulfill({ json: [
    { id: 'u1', name, service_id: 'one' }, { id: 'u2', name, service_id: 'two' },
    { id: 'u3', name: name + ' (u2)', service_id: 'one' }
  ] }));
  await page.route('**/u2/lifecycle/prepare', route => route.fulfill({ json: {
    session_id: 'change', plan_id: 'plan', plan_hash: 'hash', expires_at: Math.floor(Date.now() / 1000) + 300,
    target_name: name, running: true, action: 'restart', impact: 'Connected players will be disconnected.'
  } }));
  await page.goto('/execution-units?service=two');
  const second = page.getByRole('link', { name: name + ' (u2)', exact: true });
  await expect(second).toHaveAttribute('href', '/execution-units?unit=u2');
  await second.click();
  await expect(page.getByRole('heading', { name: name + ' (u2)', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Restart', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Restart ' + name + ' (u2)?', exact: true })).toBeVisible();
  await page.getByRole('link', { name: /Servers$/ }).click();
  await expect(page.getByRole('link', { name: name + ' (u1)', exact: true })).toBeVisible();
  await expect(second).toBeVisible();
  await expect(page.getByRole('link', { name: name + ' (u2) (u3)', exact: true })).toBeVisible();
  expect(requests.some(entry => entry.includes('/u1/'))).toBe(false);
});

test('handles read denial without loading private data or creating a session', async ({ page }) => {
  const requests = await install(page);
  await page.route('**/api/v1/execution-units', (route) => route.fulfill({ status: 403, json: { error: 'private-upstream-host' } }));
  await page.goto('/');
  const warning = page.getByRole('alert');
  await expect(warning).toContainText(/permission|access|forbidden/i);
  await expect(warning).not.toContainText('private-upstream-host');
  await expect(page.getByRole('button', { name: 'Retry', exact: true })).toHaveCount(0);
  await expect(page.getByRole('link', { name: servers[0].name })).toHaveCount(0);
  expect(requests).toEqual(['GET /api/v1/execution-units']);
});

test('retries a failed server list with just one more read', async ({ page }) => {
  const requests = await install(page);
  let available = false;
  await page.route('**/api/v1/execution-units', (route) => route.fulfill(available
    ? { json: servers }
    : { status: 503, json: { message: 'private-upstream-host', request_id: 'private-request-id' } }));
  await page.goto('/');
  const warning = page.getByRole('alert');
  await expect(warning).toBeVisible();
  await expect(warning).not.toContainText('private-');
  available = true;
  await page.getByRole('button', { name: 'Retry', exact: true }).click();
  await expect(page.getByRole('link', { name: servers[0].name })).toBeVisible();
  await expect(warning).toHaveCount(0);
  expect(requests).toEqual(['GET /api/v1/execution-units', 'GET /api/v1/execution-units']);
});

for (const path of ['/console', '/files']) {
  test(`${path} requires a named server and never opens an invalid target`, async ({ page }) => {
    const requests = await install(page);
    await page.goto(path);
    await expect(page.getByRole('link', { name: servers[1].name })).toHaveAttribute('href', path + '?unit=u2');
    await page.goto(path + '?unit=removed');
    await expect(page.getByText(/server unavailable|server.*not found|server.*unavailable/i)).toBeVisible();
    await expect(page.getByRole('button', { name: 'Connect', exact: true })).toHaveCount(0);
    expect(requests.every((entry) => entry === 'GET /api/v1/execution-units')).toBe(true);
  });
}

test('cancels a review without submitting or carrying it into another server', async ({ page }) => {
  const requests = await install(page);
  await page.route('**/u2/lifecycle/prepare', (route) => route.fulfill({ json: {
    session_id: 'change', plan_id: 'plan', plan_hash: 'hash', expires_at: Math.floor(Date.now() / 1000) + 300,
    target_name: servers[1].name, running: true, action: 'restart', impact: 'Connected players will be disconnected.'
  } }));
  await page.goto('/');
  await page.getByRole('link', { name: servers[1].name }).click();
  await page.getByRole('button', { name: 'Restart', exact: true }).click();
  await expect(page.getByRole('heading', { name: /Restart Creative/ })).toBeVisible();
  await page.getByRole('button', { name: 'Cancel', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Confirm restart' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Restart', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Confirm restart' })).toBeEnabled();
  await page.goBack();
  await page.getByRole('link', { name: servers[0].name }).click();
  await expect(page.getByRole('button', { name: 'Start', exact: true })).toBeEnabled();
  await expect(page.getByRole('button', { name: 'Confirm restart' })).toHaveCount(0);
  expect(requests.filter((entry) => entry.endsWith('/lifecycle/prepare'))).toEqual(Array(2).fill('POST /api/v1/execution-units/u2/lifecycle/prepare'));
  expect(requests.some((entry) => entry.endsWith('/execute-lifecycle'))).toBe(false);
});

test('opens the console only on Connect and only sends the entered command', async ({ page }) => {
  const requests = await install(page);
  const connections: string[] = [];
  const commands: string[] = [];
  await page.routeWebSocket('**/api/v1/execution-units/*/console', (socket) => {
    connections.push(new URL(socket.url()).pathname);
    socket.onMessage((value) => {
      commands.push(value.toString());
      socket.send('There are 2 players online.');
    });
  });
  await page.goto('/console?unit=u2');
  const connect = page.getByRole('button', { name: 'Connect', exact: true });
  await expect(connect).toBeVisible();
  expect(connections).toHaveLength(0);
  expect(requests).toEqual(['GET /api/v1/execution-units']);
  await connect.click();
  const input = page.getByRole('textbox', { name: 'Command', exact: true });
  await expect(input).toBeEnabled();
  expect(connections).toEqual(['/api/v1/execution-units/u2/console']);
  expect(requests.filter((entry) => entry.startsWith('POST '))).toEqual(['POST /api/v1/session']);
  await input.fill('list');
  await input.press('Enter');
  await expect(page.getByRole('textbox', { name: 'Console output' })).toHaveValue('There are 2 players online.');
  expect(commands).toEqual(['list']);
  await page.getByRole('button', { name: 'Disconnect', exact: true }).click();
  await expect(connect).toBeEnabled();
  await expect(input).toHaveCount(0);
  await expect(page.getByRole('alert')).toHaveCount(0);
});

test('supports keyboard navigation and the stock Bootstrap dark theme on a small screen', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 780 });
  await install(page);
  const fits = () => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
  await page.goto('/');
  const creative = page.getByRole('link', { name: servers[1].name });
  await expect(creative).toBeVisible();
  await expect(page.locator('html')).toHaveAttribute('data-bs-theme', 'dark');
  expect(await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--bs-body-bg').trim())).toBe('#212529');
  expect(await fits()).toBe(true);
  await creative.focus();
  await page.keyboard.press('Enter');
  const restart = page.getByRole('button', { name: 'Restart', exact: true });
  await expect(restart).toBeVisible();
  await expect(restart).toHaveClass(/\bbtn\b/);
  expect(await fits()).toBe(true);
  const console = page.locator('a[href="/console?unit=u2"]');
  await console.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('textbox', { name: 'Console output' })).toBeVisible();
  expect(await fits()).toBe(true);
  const files = page.getByRole('link', { name: 'Files', exact: true });
  await files.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByText('Empty directory.')).toBeVisible();
  expect(await fits()).toBe(true);
});

test('former administration pages return a not-found view without requesting private resources', async ({ page }) => {
  const requests = await install(page);
  const routes = [
    '/administration', '/operations?operation=previous', '/change-sessions?session=previous', '/services',
    '/service-detail?id=previous', '/clusters', '/cluster-revisions', '/worlds', '/proxy-pools',
    '/proxy-instances', '/external-endpoints', '/artifacts', '/plugins-mods', '/backups-restore',
    '/access-policies', '/lifecycle-decisions', '/audit'
  ];
  for (const path of routes) {
    await page.goto(path);
    await expect(page.getByText(/page not found/i)).toBeVisible();
  }
  expect(requests).toEqual([]);
});
