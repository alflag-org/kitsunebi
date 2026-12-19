import { expect, test, type Page, type WebSocketRoute } from '@playwright/test';

async function openConsole(page: Page, negotiatedProtocol: string) {
  await page.route('**/api/v1/execution-units', route => route.fulfill({ json: [{ id: 'survival', name: 'Survival' }] }));
  await page.route('**/api/v1/session', route => route.fulfill({ json: { csrf_token: 'test-token' } }));
  let socket: WebSocketRoute | undefined;
  await page.routeWebSocket('**/api/v1/execution-units/survival/console', route => { socket = route; });
  await page.goto('/console?unit=survival');
  // Playwright selects the first offered protocol on routed sockets. Supply the controller's selection.
  await page.evaluate(protocol => {
    window.WebSocket = class extends WebSocket {
      constructor(url: string | URL, protocols?: string | string[]) {
        super(url, protocols);
        if (new URL(url).pathname.endsWith('/console')) {
          this.addEventListener('open', () => Object.defineProperty(this, 'protocol', { value: protocol }), { once: true });
        }
      }
    };
  }, negotiatedProtocol);
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  await expect.poll(() => socket?.protocols()).toEqual(['kitsunebi.v1', 'kitsunebi.v1.readonly', 'csrf.test-token']);
  return socket!;
}

test('read-only console receives server output and reports a dropped connection', async ({ page }) => {
  const socket = await openConsole(page, 'kitsunebi.v1.readonly');
  const commands: string[] = [];
  socket.onMessage(value => commands.push(value.toString()));
  await expect(page.getByRole('region', { name: 'Server console' }).getByRole('status')).toHaveText('Read-only');
  await expect(page.getByRole('textbox', { name: 'Command', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Send', exact: true })).toHaveCount(0);
  socket.send('Server ready.');
  const output = page.getByRole('textbox', { name: 'Console output' });
  await expect(output).toHaveValue('Server ready.');
  await socket.close({ code: 1012 });
  await expect(page.getByRole('alert')).toContainText('Console connection closed');
  await expect(page.getByRole('button', { name: 'Connect', exact: true })).toBeEnabled();
  await expect(output).toHaveValue('Server ready.');
  expect(commands).toEqual([]);
});

test('joins process chunks across UTF-8 boundaries without inserting line breaks', async ({ page }) => {
  const socket = await openConsole(page, 'kitsunebi.v1.readonly');
  const output = page.getByRole('textbox', { name: 'Console output' });
  const bytes = Buffer.from('分割した日本語\n');
  socket.send(bytes.subarray(0, 1));
  socket.send(bytes.subarray(1, 10));
  socket.send(bytes.subarray(10));
  socket.send(Buffer.from('次の行です\n'));
  await expect(output).toHaveValue('分割した日本語\n次の行です\n');
  socket.send(bytes.subarray(0, 1));
  await socket.close();
  await expect(output).toHaveValue('分割した日本語\n次の行です\n[Binary output]');
});

test('displays UTF-8 console frames in order and recovers after invalid binary output', async ({ page }) => {
  const socket = await openConsole(page, 'kitsunebi.v1.readonly');
  await expect(page.getByRole('region', { name: 'Server console' }).getByRole('status')).toHaveText('Read-only');
  const payload = JSON.stringify({ line: 'サーバー起動' });
  socket.send('Starting');
  socket.send(Buffer.from(payload));
  socket.send(Buffer.from([0xff, 0xfe]));
  socket.send(Buffer.from('Ready'));
  await expect(page.getByRole('textbox', { name: 'Console output' }))
    .toHaveValue(['Starting', payload, '[Binary output]', 'Ready'].join('\n'));
});

test('rejects an unsupported negotiated protocol without enabling commands', async ({ page }) => {
  await openConsole(page, '');
  await expect(page.getByRole('alert')).toHaveText('The server could not open a console session.');
  await expect(page.getByRole('textbox', { name: 'Command', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Connect', exact: true })).toBeEnabled();
});
