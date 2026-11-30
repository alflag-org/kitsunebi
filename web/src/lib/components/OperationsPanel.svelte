<script lang="ts">
  import { onDestroy } from 'svelte';
  import { resourceLabel, resourceValue, parseSseEvent } from '../api';
  import type { JsonObject, OperationEvent } from '../types';
  import StateMessage from './StateMessage.svelte';

  export let resources: JsonObject[] = [];
  export let loading = false;
  export let error = '';
  export let unsupported = false;

  let selectedId = '';
  let stream: EventSource | undefined;
  let streamState: 'connecting' | 'connected' | 'error' = 'connecting';
  let events: OperationEvent[] = [];
  $: selected = resources.find((item) => String(item.id) === selectedId);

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
      if (parsed) events = [...events.slice(-119), parsed];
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
    <StateMessage kind="error" title={unsupported ? 'Operation history unavailable' : 'Unable to load operations'} detail={error} />
  {:else if resources.length === 0}
    <p class="section-state">No operations.</p>
  {:else}
    <div class="operation-layout">
      <div class="operation-list">
        <h3>Recent operations</h3>
        {#each resources as operation}
          <button class="operation-row" class:selected={String(operation.id) === selectedId}
            aria-pressed={String(operation.id) === selectedId} onclick={() => openStream(String(operation.id))}>
            <span><strong>{resourceLabel(operation)}</strong>
              {#if resourceLabel(operation) !== String(operation.id)}<small>{operation.id}</small>{/if}
            </span>
            <span>{String(resourceValue(operation, 'status', 'state') ?? 'Unknown')}</span>
          </button>
        {/each}
      </div>
      <div class="operation-detail">
        {#if selected}
          <div class="operation-toolbar">
            <h3>{resourceLabel(selected)}</h3>
            {#if streamState === 'error'}
              <button class="quiet" onclick={() => openStream(selectedId)}>Reconnect</button>
            {:else}
              <span class="stream-state" role="status">{streamState === 'connecting' ? 'Connecting…' : 'Connected'}</span>
            {/if}
          </div>
          {#if streamState === 'error'}<StateMessage kind="error" title="Progress stream unavailable" detail="Check access and reconnect." />{/if}
          {#if events.length}
            <ol class="event-log">
              {#each events as event}
                <li><span class="event-seq">#{event.sequence}</span><strong>{event.status}</strong>
                  {#if event.progress !== undefined}<span>{event.progress}%</span>{/if}
                  {#if event.message}<p>{event.message}</p>{/if}
                </li>
              {/each}
            </ol>
          {:else if streamState === 'connected'}
            <p class="muted-copy">Waiting for events…</p>
          {/if}
        {:else}
          <p class="muted-copy">Select an operation to view progress.</p>
        {/if}
      </div>
    </div>
  {/if}
</section>
