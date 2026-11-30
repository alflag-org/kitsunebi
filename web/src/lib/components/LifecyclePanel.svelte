<script lang="ts">
  import { onDestroy } from 'svelte';
  import { operatorError } from '../state';
  import ClipboardCheck from '@lucide/svelte/icons/clipboard-check';
  import { surfacePath } from '../navigation';
  import { api, resourceLabel } from '../api';
  import type { JsonObject, Operation } from '../types';
  export let units: JsonObject[] = [];
  export let csrfToken = '';
  type Preview = { session_id: string; plan_id: string; plan_hash: string; action: string; target_name: string; running: boolean; impact: string; expires_at: number };
  export let unit = '';
  let action = 'restart';
  let preview: Preview | undefined;
  let result: Operation | undefined;
  let key = '';
  let expiryTimer: ReturnType<typeof setTimeout>;
  function expirePreview() {
    preview = undefined;
    error = 'The confirmation expired. Review the operation again.';
  }
  onDestroy(() => clearTimeout(expiryTimer));
  export let busy = false;
  let error = '';
  $: if (!units.some((value) => String(value.id) === unit)) { unit = String(units[0]?.id ?? ''); preview = undefined; }
  function reset() { clearTimeout(expiryTimer); preview = undefined; result = undefined; error = ''; }
  function headers(id: string) { return { 'X-CSRF-Token': csrfToken, 'Idempotency-Key': id }; }
  async function prepare() {
    if (busy || !unit || !csrfToken) return;
    busy = true; reset();
    try {
      const response = await api<Preview>(`/execution-units/${encodeURIComponent(unit)}/lifecycle/prepare`, { method: 'POST', headers: headers(crypto.randomUUID()), body: JSON.stringify({ action }) });
      if (response.error) error = [403, 404].includes(response.error.status) ? 'This target is unavailable or you do not have permission for this operation.' : operatorError(response.error);
      else if (response.data) {
        preview = response.data;
        key = crypto.randomUUID();
        expiryTimer = setTimeout(expirePreview, Math.max(0, preview.expires_at * 1000 - Date.now()));
      }
    } finally { busy = false; }
  }
  async function execute() {
    if (busy || !preview || !csrfToken) return;
    if (Date.now() >= preview.expires_at * 1000) { expirePreview(); return; }
    busy = true; error = '';
    clearTimeout(expiryTimer);
    try {
      const response = await api<Operation>(`/change-sessions/${encodeURIComponent(preview.session_id)}/execute-lifecycle`, { method: 'POST', headers: headers(key), body: JSON.stringify({ plan_id: preview.plan_id, plan_hash: preview.plan_hash }) });
      if (response.error) {
        error = response.error.status === 409 ? 'The confirmed state changed or the operation could not be verified. Inspect operation history before preparing another change.' : `${operatorError(response.error)} Check operation history before retrying.`;
        if (response.error.status === 409) preview = undefined;
        else expiryTimer = setTimeout(expirePreview, Math.max(0, preview.expires_at * 1000 - Date.now()));
      } else result = response.data;
    } finally { busy = false; }
  }
</script>

<section class="panel lifecycle-panel" aria-labelledby="lifecycle-title">
  <h2 id="lifecycle-title">Start, stop or restart</h2>
  <div class="file-toolbar">
    <div class="form-field"><label for="lifecycle-target">Target</label><select id="lifecycle-target" bind:value={unit} onchange={reset} disabled={busy}>{#each units as item}<option value={String(item.id)}>{resourceLabel(item)}</option>{/each}</select></div>
    <div class="form-field"><label for="lifecycle-action">Operation</label><select id="lifecycle-action" bind:value={action} onchange={reset} disabled={busy}><option value="start">Start</option><option value="stop">Stop</option><option value="restart">Restart</option></select></div>
    <button class="primary" onclick={prepare} disabled={busy || !unit || !csrfToken}><ClipboardCheck size={16} />Review operation</button>
  </div>
  {#if preview && !result}
    <div class="panel-head"><div><h3>{preview.target_name}</h3><p>Currently {preview.running ? 'running' : 'stopped'}. {preview.impact}</p></div></div>
    <button class="primary" onclick={execute} disabled={busy}>{busy ? 'Executing…' : `Confirm ${preview.action}`}</button>
  {/if}
  {#if result}<p role="status">Operation {result.status === 'accepted' ? 'completed and verified' : result.status}.</p><a class="text-link" href={surfacePath('Operations')}>View operation history →</a>{/if}
  {#if error}<p role="alert">{error}</p>{/if}
</section>
