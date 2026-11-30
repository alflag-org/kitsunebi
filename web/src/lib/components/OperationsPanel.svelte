<script lang="ts">
  import { onDestroy } from 'svelte';
  import { resourceValue, parseSseEvent } from '../api';
  import type { JsonObject, OperationEvent } from '../types';
  import StateMessage from './StateMessage.svelte';

  export let resources: JsonObject[] = [];
  export let loading = false;
  export let error = '';
  export let unsupported = false;
  export let onRetry: (() => void) | undefined = undefined;

  let selectedId = '';
  let stream: EventSource | undefined;
  let streamState: 'connecting' | 'connected' | 'complete' | 'error' = 'connecting';
  let events: OperationEvent[] = [];
  $: selected = resources.find((item) => String(item.id) === selectedId);

  function operationName(operation: JsonObject) {
    return String(resourceValue(operation, 'display_name', 'name', 'title', 'label') ?? `Operation ${String(operation.id).slice(-8)}`);
  }

  function statusText(status: unknown) {
    return String(status ?? 'Unknown').replace(/rolled_?back/i, 'Rolled back');
  }

  function closeStream() {
    stream?.close();
    stream = undefined;
  }

  function openStream(id: string) {
    closeStream();
    selectedId = id;
    streamState = 'connecting';
    events = [];
    const source = new EventSource(`/api/v1/operations/${encodeURIComponent(id)}/events`, { withCredentials: true });
    stream = source;
    source.onopen = () => { if (stream === source) streamState = 'connected'; };
    source.addEventListener('operation', (event) => {
      if (stream !== source) return;
      const parsed = parseSseEvent(`data: ${(event as MessageEvent).data}`);
      if (!parsed || parsed.operation_id !== id || typeof parsed.status !== 'string') return;
      const previous = events.at(-1);
      if (!previous || previous.status !== parsed.status || previous.message !== parsed.message || previous.progress !== parsed.progress) {
        events = [...events.slice(-119), parsed];
      }
      if (['accepted', 'rolledback', 'rolled_back', 'failed'].includes(parsed.status.toLowerCase())) {
        streamState = 'complete';
        closeStream();
      }
    });
    source.onerror = () => {
      if (stream !== source) return;
      streamState = 'error';
      closeStream();
    };
  }

  onDestroy(closeStream);
</script>

<section class="operations-workspace" aria-label="Operation history">
  {#if loading}
    <p class="section-state" role="status">Loading operations…</p>
  {:else if error}
    <StateMessage kind="error" title={unsupported ? 'Operation history unavailable' : 'Unable to load operations'} detail={error} {onRetry} />
  {:else if resources.length === 0}
    <p class="section-state">No operations.</p>
  {:else}
    <div class:operation-layout={Boolean(selected)}>
      <div class="operation-list">
        {#each resources as operation}
          <button class="operation-row" class:selected={String(operation.id) === selectedId}
            aria-pressed={String(operation.id) === selectedId} onclick={() => { if (String(operation.id) !== selectedId) openStream(String(operation.id)); }}>
            <strong>{operationName(operation)}</strong>
            <span>{statusText((String(operation.id) === selectedId && events.at(-1)?.status) || resourceValue(operation, 'status', 'state'))}</span>
          </button>
        {/each}
      </div>
      {#if selected}
        <div class="operation-detail">
          <div class="operation-toolbar">
            <h3>{operationName(selected)}</h3>
            {#if streamState === 'error'}
              <button class="quiet" onclick={() => openStream(selectedId)}>Reconnect</button>
            {:else if streamState !== 'complete'}
              <span class="stream-state" role="status">{streamState === 'connecting' ? 'Connecting…' : 'Connected'}</span>
            {/if}
          </div>
          {#if streamState === 'error'}<StateMessage kind="error" title="Progress stream unavailable" detail="Check access and reconnect." />{/if}
          {#if events.length}
            <ol class="event-log">
              {#each events as event}
                <li><strong>{statusText(event.status)}</strong>
                  {#if typeof event.progress === 'number'}<span>{event.progress}%</span>{/if}
                  {#if event.message}<p>{event.message}</p>{/if}
                </li>
              {/each}
            </ol>
          {:else if streamState === 'connected'}
            <p class="muted-copy">Waiting for events…</p>
          {/if}
        </div>
      {/if}
    </div>
  {/if}
</section>
