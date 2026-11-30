<script lang="ts">
  import type { Surface } from '../navigation';
  import { fieldValue, policyGrants, recordName, recordReferences, resourceView } from '../resourcePresentation';
  import type { JsonObject } from '../types';
  import StateMessage from './StateMessage.svelte';

  export let surface: Surface;
  export let resource: JsonObject | undefined;
  export let title: string;
  export let backHref = '';
  export let loading = false;
  export let error = '';
  export let unsupported = false;
  export let onBack: () => void = () => {};
  export let onRetry: (() => void) | undefined = undefined;

  let heading: HTMLHeadingElement;
  $: if (resource && !backHref && heading) heading.focus();

  function closeDetails() {
    document.getElementById(`record-${resource?.id}`)?.focus();
    onBack();
  }

  $: view = resourceView(surface);
  $: fields = resource ? [...view.columns, ...(view.details ?? [])]
    .map((field) => ({ label: field[1], value: fieldValue(resource!, field) }))
    .filter((field) => field.value) : [];
  $: references = resource ? recordReferences(surface, resource) : [];
  $: grants = resource && surface === 'Access policies' ? policyGrants(resource) : [];
</script>

<section class="panel detail-panel" aria-labelledby="detail-title">
  <div class="panel-head">
    <h2 id="detail-title" bind:this={heading} tabindex="-1">{resource && !backHref ? recordName(surface, resource) : title}</h2>
    {#if backHref}
      <a class="back-link" href={backHref}>← All services</a>
    {:else}
      <button class="back-link" onclick={closeDetails}>Close details</button>
    {/if}
  </div>
  {#if loading}
    <p class="section-state" role="status">Loading details…</p>
  {:else if error}
    <StateMessage kind="error" title={unsupported ? 'Unavailable' : 'Unable to load details'} detail={error} {onRetry} />
  {:else if resource}
    {#if fields.length}
      <dl class="detail-grid">
        {#each fields as { label, value }}<div><dt>{label}</dt><dd>{value}</dd></div>{/each}
      </dl>
    {/if}
    {#key resource.id}
      {#if grants.length}
        <details class="record-disclosure"><summary>Access grants</summary>
          <dl class="detail-grid">
            {#each grants as grant}
              <div><dt>{grant.role || 'Grant'}</dt>
                {#if grant.actor}<dd>Actor {grant.actor}</dd>{/if}
                <dd>{grant.scope ? 'Service ' + grant.scope : 'No service scope'}</dd>
                <dd>{grant.permissions.join(', ') || 'No permissions'}</dd>
              </div>
            {/each}
          </dl>
        </details>
      {/if}
      {#if references.length}
        <details class="record-disclosure"><summary>Identifiers</summary>
          <dl class="detail-grid">
            {#each references as { label, value }}<div><dt>{label}</dt><dd>{value}</dd></div>{/each}
          </dl>
        </details>
      {/if}
    {/key}
  {:else}
    <p class="section-state">No record selected.</p>
  {/if}
</section>

<style>
  .record-disclosure { border-top: 1px solid var(--line); }
  .record-disclosure summary { padding: .8rem 1.35rem; color: var(--muted); cursor: pointer; font-size: .85rem; }
</style>
