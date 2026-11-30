<script lang="ts">
  import { resourceValue } from '../api';
  import { safeDisplay } from '../state';
  import type { JsonObject } from '../types';
  export let resource: JsonObject | undefined;
  export let title: string;
  export let backHref = '';
  export let endpoint = '';
  export let loading = false;
  export let error = '';
  export let unsupported = false;
  export let onBack: () => void = () => {};
  const priority = ['state', 'status', 'desired_state', 'observed_state', 'lifecycle', 'cluster', 'revision', 'world', 'runtime', 'version', 'etag', 'updated_at'];
</script>

<section class="panel detail-panel" aria-labelledby="detail-title">
  <div class="panel-head"><div>{#if backHref}<a class="back-link" href={backHref}>← All services</a>{:else}<button class="back-link" onclick={onBack}>Close details</button>{/if}<h2 id="detail-title">{title}</h2>{#if resource}<p>{resource.id}</p>{/if}</div>{#if endpoint}<span class="endpoint-label">{endpoint}</span>{/if}</div>
  {#if loading}<p class="section-state" role="status">Loading details…</p>
  {:else if error}<div class="list-state"><div class="state-message error"><span class="state-mark">!</span><div><strong>{unsupported ? 'Capability unavailable' : 'Unable to load detail'}</strong><span>{error}</span></div></div></div>
  {:else if resource}<dl class="detail-grid">{#each [...priority.filter((key) => resource[key] !== undefined), ...Object.keys(resource).filter((key) => !priority.includes(key) && key !== 'id')] as key}<div><dt>{key.replaceAll('_', ' ')}</dt><dd>{safeDisplay(key, resourceValue(resource, key))}</dd></div>{/each}</dl>
  {:else}<div class="list-state"><div class="state-message empty"><span class="state-mark">·</span><div><strong>Select a record</strong></div></div></div>{/if}
</section>
