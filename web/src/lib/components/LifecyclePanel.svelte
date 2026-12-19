<script lang="ts">
  import { onDestroy } from 'svelte';
  import { api, session } from '../api';
  import { operatorError } from '../errors';
  import type { Server } from '../navigation';
  import type { Operation } from '../types';

  export let server: Server;
  $: unitId = server.id;

  const actions = { start: 'Start', stop: 'Stop', restart: 'Restart' } as const;
  type Action = keyof typeof actions;
  type Preview = {
    session_id: string;
    plan_id: string;
    plan_hash: string;
    action: Action;
    target_name: string;
    running: boolean;
    impact: string;
    expires_at: number;
  };

  let confirmation: { unit: string; preview: Preview; key: string; csrfToken: string } | undefined;
  let resultStatus = '';
  let error = '';
  let busy = false;
  let timer: ReturnType<typeof setTimeout>;
  let disposed = false;

  function clearConfirmation() {
    clearTimeout(timer);
    confirmation = undefined;
  }

  function expire() {
    clearConfirmation();
    error = 'The confirmation expired. Review the operation again.';
  }

  function headers(key: string, csrfToken: string) {
    return { 'X-CSRF-Token': csrfToken, 'Idempotency-Key': key };
  }

  async function prepare(action: Action) {
    if (disposed || busy || !unitId) return;
    const target = unitId;
    busy = true;
    clearConfirmation();
    resultStatus = '';
    error = '';
    try {
      const auth = await session();
      if (disposed || target !== unitId) return;
      if (auth.error || !auth.data?.csrf_token) {
        error = auth.error ? operatorError(auth.error) : 'The operator session is unavailable.';
        return;
      }
      const csrfToken = auth.data.csrf_token;
      const response = await api<Preview>(`/execution-units/${encodeURIComponent(target)}/lifecycle/prepare`, {
        method: 'POST', headers: headers(crypto.randomUUID(), csrfToken), body: JSON.stringify({ action })
      });
      if (disposed || target !== unitId) return;
      if (response.error) {
        error = operatorError(response.error);
        return;
      }
      const preview = response.data;
      if (!preview?.session_id || !preview.plan_id || !preview.plan_hash || preview.target_name !== server.name ||
          preview.action !== action || typeof preview.running !== 'boolean' || !Number.isFinite(preview.expires_at)) {
        error = 'The controller did not confirm the requested operation.';
        return;
      }
      const remaining = preview.expires_at * 1000 - Date.now();
      if (remaining <= 0) { expire(); return; }
      confirmation = { unit: target, preview, key: crypto.randomUUID(), csrfToken };
      timer = setTimeout(expire, remaining);
    } finally {
      busy = false;
    }
  }

  async function execute(review: NonNullable<typeof confirmation>) {
    if (disposed || busy || review !== confirmation || review.unit !== unitId) return;
    const { unit, preview, key, csrfToken } = review;
    if (Date.now() >= preview.expires_at * 1000) { expire(); return; }
    busy = true;
    clearTimeout(timer);
    error = '';
    try {
      const response = await api<Operation>(`/change-sessions/${encodeURIComponent(preview.session_id)}/execute-lifecycle`, {
        method: 'POST', headers: headers(key, csrfToken),
        body: JSON.stringify({ plan_id: preview.plan_id, plan_hash: preview.plan_hash })
      });
      if (disposed || unit !== unitId) return;
      clearConfirmation();
      if (response.error) {
        error = `${operatorError(response.error)} Check the operation with the CLI before retrying.`;
      } else if (response.data?.id && typeof response.data.status === 'string' && response.data.status) {
        resultStatus = response.data.status;
      } else {
        error = 'The result could not be confirmed. Check the operation with the CLI before retrying.';
      }
    } finally {
      busy = false;
    }
  }

  onDestroy(() => { disposed = true; clearConfirmation(); });
</script>

<section aria-label="Power">
  {#if confirmation && confirmation.unit === unitId}
    {@const review = confirmation}
    <div class="card">
      <div class="card-body">
        <h2 class="h5 card-title text-break">{actions[review.preview.action]} {server.label}?</h2>
        <p class="card-text">Currently {confirmation.preview.running ? 'running' : 'stopped'}. {confirmation.preview.impact}</p>
        <div class="d-flex flex-wrap gap-2">
          <button type="button" class="btn btn-primary" disabled={busy} onclick={() => execute(review)}>
            {busy ? 'Executing…' : `Confirm ${confirmation.preview.action}`}
          </button>
          <button type="button" class="btn btn-secondary" disabled={busy} onclick={clearConfirmation}>Cancel</button>
        </div>
      </div>
    </div>
  {:else}
    <div class="d-flex flex-wrap gap-2" role="group" aria-label="Power controls">
      {#each Object.entries(actions) as [key, label]}
        <button type="button" class="btn btn-secondary" disabled={busy || !unitId}
          onclick={() => prepare(key as Action)}>{label}</button>
      {/each}
    </div>
    {#if busy}<p class="text-body-secondary mt-3" role="status">Preparing confirmation…</p>{/if}
  {/if}
  {#if resultStatus}
    <p class="alert alert-secondary mt-3" role="status">Operation {resultStatus}.</p>
  {/if}
  {#if error}
    <div class="alert alert-warning mt-3" role="alert">{error}</div>
  {/if}
</section>
