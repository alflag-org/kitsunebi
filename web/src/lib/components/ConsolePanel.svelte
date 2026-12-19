<script lang="ts">
  import { onDestroy, tick } from 'svelte';
  import { session, wsUrl } from '../api';
  import { operatorError } from '../errors';

  export let unitId: string;
  const commandProtocol = 'kitsunebi.v1';
  const readOnlyProtocol = 'kitsunebi.v1.readonly';
  let handshake: AbortController | undefined;

  let socket: WebSocket | undefined;
  let output: HTMLTextAreaElement;
  let chunks: string[] = [];
  let error = '';
  $: connected = Boolean(socket && socket.readyState === WebSocket.OPEN);
  $: writable = connected && socket?.protocol === commandProtocol;

  async function append(chunk: string) {
    const atEnd = !output || output.scrollHeight - output.scrollTop - output.clientHeight <= 4;
    chunks = [...chunks.slice(-199), chunk];
    if (atEnd) {
      await tick();
      if (output) output.scrollTop = output.scrollHeight;
    }
  }

  async function connect() {
    if (!unitId || socket || handshake) return;
    const controller = new AbortController();
    handshake = controller;
    error = '';
    chunks = [];
    let relay: WebSocket;
    try {
      const result = await session(controller.signal);
      if (controller.signal.aborted) return;
      if (result.error) { error = operatorError(result.error); return; }
      if (!result.data?.csrf_token) { error = 'Console session unavailable.'; return; }
      relay = new WebSocket(wsUrl(`/execution-units/${encodeURIComponent(unitId)}/console`), [commandProtocol, readOnlyProtocol, `csrf.${result.data.csrf_token}`]);
      relay.binaryType = 'arraybuffer';
    } catch {
      if (!controller.signal.aborted) error = 'Could not open the console connection.';
      return;
    } finally {
      if (handshake === controller) handshake = undefined;
    }
    socket = relay;
    relay.onopen = () => {
      if (socket !== relay) return;
      if (relay.protocol !== commandProtocol && relay.protocol !== readOnlyProtocol) {
        error = 'The server could not open a console session.';
        disconnect();
        return;
      }
      socket = relay;
    };
    // GameAP splits the process byte stream at arbitrary boundaries, even within a character.
    const utf8 = new TextDecoder('utf-8', { fatal: true });
    let previousWasMessage = false;
    function receive(data?: string | ArrayBuffer) {
      let message = typeof data === 'string';
      let text: string;
      try {
        text = typeof data === 'string' ? data : utf8.decode(data, { stream: data !== undefined });
      } catch {
        text = '[Binary output]';
        message = true;
      }
      if (!text) return;
      const last = chunks.at(-1);
      const separate = (message || previousWasMessage) && last && !last.endsWith('\n');
      previousWasMessage = message;
      void append(separate ? '\n' + text : text);
    }
    relay.onmessage = (event) => {
      if (socket === relay) receive(event.data);
    };
    relay.onerror = () => {
      if (socket === relay) error = 'The console connection failed.';
    };
    relay.onclose = () => {
      if (socket !== relay) return;
      receive();
      socket = undefined;
      if (!error) error = 'Console connection closed. Connect again to resume.';
    };
  }

  function disconnect() {
    handshake?.abort();
    handshake = undefined;
    const relay = socket;
    socket = undefined;
    relay?.close();
  }

  function send(event: SubmitEvent & { currentTarget: HTMLFormElement }) {
    event.preventDefault();
    const command = String(new FormData(event.currentTarget).get('command') ?? '');
    if (!socket || socket.readyState !== WebSocket.OPEN || socket.protocol !== commandProtocol || !command.trim()) return;
    try {
      socket.send(command);
      event.currentTarget.reset();
    } catch {
      error = 'Could not send the command. Reconnect to try again.';
      disconnect();
    }
  }

  onDestroy(disconnect);
</script>

<section class="vstack gap-3" aria-label="Server console">
  <div class="d-flex align-items-center gap-3">
    <span class="text-body-secondary" role="status">{connected ? writable ? 'Connected' : 'Read-only' : socket || handshake ? 'Connecting…' : 'Disconnected'}</span>
    {#if socket || handshake}
      <button type="button" class="btn btn-secondary" onclick={disconnect}>Disconnect</button>
    {:else}
      <button type="button" class="btn btn-primary" onclick={connect} disabled={!unitId}>Connect</button>
    {/if}
  </div>
  {#if error}<div class="alert alert-danger mb-0" role="alert">{error}</div>{/if}
  <textarea bind:this={output} class="form-control font-monospace bg-body-tertiary" rows="15" readonly
    aria-label="Console output" placeholder="No output." value={chunks.join('')}></textarea>
  {#if writable}
    <form class="input-group" onsubmit={send}>
      <label class="visually-hidden" for="command">Command</label>
      <input class="form-control font-monospace" id="command" name="command" placeholder="Send a command" autocomplete="off" required />
      <button class="btn btn-primary" type="submit">Send</button>
    </form>
  {/if}
</section>
