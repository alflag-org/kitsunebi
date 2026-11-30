import { expect, test, type Page } from '@playwright/test';

const services = [
  { id: 's1', display_name: 'Survival', key: 'survival', current_cluster: 'c1', lifecycle: 'Active' },
  { id: 's2', display_name: 'Creative', key: 'creative', current_cluster: null, lifecycle: 'Maintenance' }
];
const units = [{ id: 'u1', name: 'Survival / main', service_id: 's1' }, { id: 'u2', name: 'Creative / build', service_id: 's2' }];

async function install(page: Page) {
  const records: Record<string, unknown> = {
    session: { csrf_token: 'test' },
    services,
    'services/s1': services[0],
    clusters: [{ id: 'c1', key: 'survival-main' }],
    'execution-units': units
  };
  const requests: string[] = [];
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname;
    if (path === '/health' || path.startsWith('/api/v1/')) requests.push(`${request.method()} ${path}`);
  });
  await page.route('**/health', (route) => route.fulfill({ json: { status: 'healthy' } }));
  await page.route('**/api/v1/**', (route) => {
    const path = new URL(route.request().url()).pathname.slice('/api/v1/'.length);
    return route.fulfill(path in records ? { json: records[path] } : { status: 404, json: { error: 'missing' } });
  });
  return requests;
}

test('searches real service names and clusters, filters lifecycle and opens a reloadable detail', async ({ page }) => {
  const requests = await install(page);
  await page.goto('/');
  const directory = page.getByRole('region', { name: 'Service directory' });
  await expect(directory.getByRole('row')).toHaveCount(3);
  await expect(directory.getByText('survival-main')).toBeVisible();
  expect([...requests].sort()).toEqual(['GET /api/v1/clusters', 'GET /api/v1/services']);
  await expect(page.getByRole('button', { name: 'Refresh', exact: true })).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Active changes' })).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'Dashboard', exact: true })).toHaveCount(0);
  await page.getByRole('combobox', { name: 'Filter by lifecycle' }).selectOption('Maintenance');
  await expect(directory.getByRole('row')).toHaveCount(2);
  await expect(directory.getByRole('link', { name: /Creative/ })).toBeVisible();
  await page.getByRole('button', { name: 'Clear filters' }).click();
  await page.getByRole('searchbox').fill('survival-main');
  await expect(directory.getByRole('row')).toHaveCount(2);
  await directory.getByRole('link', { name: /Survival/ }).click();
  await expect(page).toHaveURL(/\/service-detail\?id=s1$/);
  await page.reload();
  await expect(page.getByRole('heading', { level: 1, name: 'Survival' })).toBeVisible();
  await page.getByRole('link', { name: 'View execution units' }).click();
  await expect(page.getByRole('button', { name: units[0].name })).toBeVisible();
  await expect(page.getByRole('button', { name: units[1].name })).toHaveCount(0);
  await page.goBack();
  await expect(page.getByRole('heading', { level: 1, name: 'Survival' })).toBeVisible();
  await page.goBack();
  await expect(page.getByRole('heading', { level: 1, name: 'Services', exact: true })).toBeVisible();
});

test('keeps services readable when clusters are unavailable', async ({ page }) => {
  await install(page);
  await page.route('**/api/v1/clusters', (route) => route.fulfill({ status: 403, json: { error: 'Forbidden' } }));
  await page.goto('/');
  await expect(page.getByRole('alert')).toContainText('Cluster names unavailable');
  await expect(page.getByRole('button', { name: 'Retry', exact: true })).toHaveCount(0);
  await expect(page.getByRole('row', { name: /Survival/ })).toContainText('Name unavailable');
  await expect(page.getByRole('row', { name: /Creative/ })).toContainText('Unassigned');
});

test('retries a failed cluster lookup without reloading services or replaying actions', async ({ page }) => {
  const requests = await install(page);
  let available = false;
  await page.route('**/api/v1/clusters', (route) => route.fulfill(available
    ? { json: [{ id: 'c1', key: 'survival-main' }] }
    : { status: 503, json: { message: 'private-upstream-host', request_id: 'private-request-id' } }));
  await page.goto('/services');
  const warning = page.getByRole('alert');
  await expect(warning).toContainText('Cluster names unavailable');
  await expect(warning).not.toContainText('private-upstream-host');
  await page.getByRole('combobox', { name: 'Filter by lifecycle' }).selectOption('Active');

  const beforeRetry = requests.length;
  available = true;
  await warning.getByRole('button', { name: 'Retry' }).click();
  await expect(page.getByRole('row', { name: /Survival/ })).toContainText('survival-main');
  await expect(warning).toHaveCount(0);
  await expect(page.getByRole('combobox', { name: 'Filter by lifecycle' })).toHaveValue('Active');
  expect(requests.slice(beforeRetry)).toEqual(['GET /api/v1/clusters']);
});

test('lists both plugins and mods while keeping internal artifact metadata out of the workspace', async ({ page }) => {
  await install(page);
  const records = [
    { id: 'p', name: 'WorldEdit', kind: 'plugin' },
    { id: 'm', name: 'Lithium', kind: 'mod' },
    { id: 's', name: 'Paper server', kind: 'server' }
  ].map((record) => ({
    ...record, version: '1.0.0', filename: `${record.name}.jar`,
    digest: 'a'.repeat(64), metadata: 'private-build-metadata'
  }));
  await page.route('**/api/v1/artifacts*', (route) => route.fulfill({ json: records }));
  await page.goto('/plugins-mods');
  await expect(page.getByRole('button', { name: 'WorldEdit' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Lithium' })).toBeVisible();
  await expect(page.getByText('Paper server')).toHaveCount(0);
  await page.getByRole('button', { name: 'Lithium' }).click();
  await expect(page.getByRole('button', { name: 'Close details' })).toBeVisible();
  const visible = await page.locator('main').innerText();
  expect(visible).not.toContain('private-build-metadata');
  expect(visible).not.toContain('a'.repeat(64));
});

test('reviews only the selected execution unit and discards confirmation on target change', async ({ page }) => {
  await install(page);
  const reviewed: string[] = [];
  await page.route('**/lifecycle/prepare', (route) => {
    reviewed.push(new URL(route.request().url()).pathname);
    return route.fulfill({ json: {
      session_id: 'change', plan_id: 'plan', plan_hash: 'hash', expires_at: Math.floor(Date.now() / 1000) + 300,
      target_name: units[1].name, running: true, action: 'restart', impact: 'Connected players will be disconnected.'
    } });
  });
  await page.goto('/execution-units');
  await page.getByRole('button', { name: units[1].name }).click();
  await expect(page.getByLabel('Target', { exact: true })).toHaveValue('u2');
  await page.getByRole('button', { name: 'Review operation' }).click();
  await expect(page.getByRole('button', { name: 'Confirm restart' })).toBeEnabled();
  await page.getByRole('button', { name: units[0].name }).click();
  await expect(page.getByLabel('Target', { exact: true })).toHaveValue('u1');
  await expect(page.getByRole('button', { name: 'Confirm restart' })).toHaveCount(0);
  expect(reviewed).toEqual(['/api/v1/execution-units/u2/lifecycle/prepare']);
});

test('navigates the mobile workspace by keyboard without horizontal overflow', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 780 });
  await install(page);
  await page.goto('/');
  await expect(page.getByRole('link', { name: /Survival/ })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  const menu = page.getByRole('button', { name: 'Open navigation' });
  await menu.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(menu).toBeFocused();
  await menu.click();
  await page.getByRole('link', { name: 'Files', exact: true }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(page).toHaveURL(/\/files$/);
  await expect(page.getByRole('combobox', { name: 'Execution Unit' })).toHaveValue('u1');
});
