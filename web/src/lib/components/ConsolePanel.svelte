<script lang="ts">
  import StateMessage from "./StateMessage.svelte";
  import { onDestroy } from 'svelte';
  import type { JsonObject } from '../types';
  import { resourceLabel, wsUrl } from '../api';
  export let units: JsonObject[] = [];
  export let selectedUnitId = '';
  export let csrfToken = '';
  export let onUnitChange: (id: string) => void = () => {};
  export let unsupported = false;
  let socket: WebSocket | undefined; let command = ''; let connection: 'idle' | 'connecting' | 'connected' | 'closed' | 'error' = 'idle'; let message = ''; let frames: string[] = [];
  function connect() {
    if (!selectedUnitId || !csrfToken || unsupported || socket) return;
    connection = 'connecting';
    message = '';
    frames = [];
    const relay = new WebSocket(wsUrl(`/execution-units/${encodeURIComponent(selectedUnitId)}/console`), ['kitsunebi.v1', `csrf.${csrfToken}`]);
    socket = relay;
    relay.onopen = () => {
      if (socket !== relay) return;
      if (relay.protocol !== 'kitsunebi.v1') {
        message = 'The server could not open a console session.';
        connection = 'error';
        relay.close(1002, 'protocol mismatch');
      } else connection = 'connected';
    };
    relay.onmessage = (event) => {
      if (socket === relay) frames = [...frames.slice(-199), typeof event.data === 'string' ? event.data : '[Binary output]'];
    };
    relay.onerror = () => {
      if (socket !== relay) return;
      connection = 'error';
      message = 'Console connection failed.';
    };
    relay.onclose = () => {
      if (socket !== relay) return;
      if (connection !== 'error') connection = 'closed';
      socket = undefined;
    };
  }
  function send() { if (!socket || connection !== 'connected' || !command.trim()) return; socket.send(command); frames = [...frames, `> ${command}`]; command = ''; }
  function close() { socket?.close(); socket = undefined; if (connection === 'connected' || connection === 'connecting') connection = 'closed'; }
  onDestroy(close);
</script>

<section class="console-workspace" aria-label="Execution console">
  {#if unsupported}
    <StateMessage title="Console access unavailable for this target" />
  {:else}
    <div class="console-toolbar">
      <label>Execution unit<select value={selectedUnitId} onchange={(event) => onUnitChange(event.currentTarget.value)}>
        {#each units as unit}<option value={String(unit.id)}>{resourceLabel(unit)}</option>{/each}
      </select></label>
      <span class="stream-state" role="status">
        <span class="status-dot {connection === 'connected' ? 'good' : connection === 'error' ? 'bad' : 'neutral'}"></span>
        {connection === 'connected' ? 'Connected' : connection === 'connecting' ? 'Connecting…' : 'Disconnected'}
      </span>
      {#if socket}
        <button class="quiet" onclick={close}>Disconnect</button>
      {:else}
        <button class="quiet" onclick={connect} disabled={!csrfToken || !selectedUnitId}>Connect</button>
      {/if}
    </div>
    {#if message}<StateMessage kind="error" title={message} />{/if}
    <div class="console-screen" role="log" aria-label="Console output">
      {#if frames.length}
        {#each frames as frame}<pre>{frame}</pre>{/each}
      {:else}
        <span class="console-empty">{connection === 'connected' ? 'Waiting for output…' : 'No output.'}</span>
      {/if}
    </div>
    {#if connection === 'connected'}
      <div class="command-bar">
        <label class="sr-only" for="command">Command</label>
        <input id="command" bind:value={command} onkeydown={(event) => event.key === 'Enter' && send()} placeholder="Send a command" />
        <button class="primary" onclick={send} disabled={!command.trim()}>Send</button>
      </div>
    {/if}
  {/if}
</section>
