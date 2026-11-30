<script lang="ts">
  import { onMount } from 'svelte';
  import Search from '@lucide/svelte/icons/search';
  import { api, collection, resourceValue } from '../api';
  import { servicePath } from '../navigation';
  import { canRetryRead, driftState, operatorError } from '../state';
  import type { ApiError, JsonObject } from '../types';
  import StateMessage from './StateMessage.svelte';

  type List = { items: JsonObject[]; error?: ApiError };
  let services: List | undefined;
  let clusters: List | undefined;
  const request = new AbortController();
  let query = '';
  let filter = '';
  const phases = ['Active', 'Testing', 'Planned', 'Maintenance', 'Sunsetting', 'Archived'];

  async function read(path: string): Promise<List | undefined> {
    try {
      const result = await api<unknown>(path, { signal: request.signal });
      if (!request.signal.aborted) return { items: collection(result.data), error: result.error };
    } catch (cause) {
      if (!request.signal.aborted) throw cause;
    }
  }

  async function loadClusters() {
    clusters = undefined;
    clusters = await read('/clusters');
  }

  async function loadServices() {
    services = undefined;
    services = await read('/services');
    if (services?.items.some((item) => item.current_cluster)) await loadClusters();
  }

  onMount(() => {
    void loadServices();
    return () => request.abort();
  });

  function serviceName(item: JsonObject): string {
    return String(resourceValue(item, 'display_name', 'name', 'key') ?? 'Unnamed service');
  }

  function duplicateServiceNames(items: JsonObject[]) {
    const seen = new Set<string>();
    const duplicates = new Set<string>();
    for (const item of items) {
      const name = serviceName(item).toLowerCase();
      if (seen.has(name)) duplicates.add(name);
      seen.add(name);
    }
    return duplicates;
  }

  function phase(item: JsonObject): string {
    const raw = String(resourceValue(item, 'lifecycle', 'state') ?? 'Unknown');
    return phases.find((value) => value.toLowerCase() === raw.toLowerCase()) ?? raw;
  }

  function groupPhases(items: JsonObject[]) {
    const counts = new Map<string, number>();
    for (const item of items) {
      const name = phase(item);
      counts.set(name, (counts.get(name) ?? 0) + 1);
    }
    return [...new Set([...phases, ...counts.keys()])].filter((name) => counts.has(name))
      .map((name) => ({ name, count: counts.get(name)! }));
  }

  $: all = services?.items ?? [];
  $: groups = groupPhases(all);
  $: duplicateNames = duplicateServiceNames(all);
  $: clusterNames = new Map(clusters?.items.map((item) => [
    String(item.id), resourceValue(item, 'display_name', 'name', 'key')
  ]));
  $: term = query.trim().toLowerCase();
  $: matches = all.filter((item) => (!filter || phase(item) === filter) &&
    [serviceName(item), item.key, clusterNames.get(String(item.current_cluster))]
      .some((value) => String(value ?? '').toLowerCase().includes(term)));
</script>

<section class="directory panel" aria-label="Service directory">
  {#if !services}<p class="section-state" role="status">Loading services…</p>
  {:else if services.error}<StateMessage kind="error" title="Services unavailable" detail={operatorError(services.error)} onRetry={canRetryRead(services.error) ? loadServices : undefined} />
  {:else if !all.length}<p class="section-state">No services available.</p>
  {:else}
    <div class="directory-tools">
      <label class="search-box"><Search size={16} /><span class="sr-only">Search by service or cluster</span><input type="search" placeholder="Search services" bind:value={query} /></label>
      <label class="lifecycle-filter">
        <span class="sr-only">Filter by lifecycle</span>
        <select bind:value={filter}>
          <option value="">All lifecycles</option>
          {#each groups as group}<option value={group.name}>{group.name} ({group.count})</option>{/each}
        </select>
      </label>
      {#if term || filter}<button class="text-link" onclick={() => { query = ''; filter = ''; }}>Clear filters</button>{/if}
    </div>
    {#if clusters?.error}<StateMessage kind="error" title="Cluster names unavailable" detail={operatorError(clusters.error)} onRetry={canRetryRead(clusters.error) ? loadClusters : undefined} />{/if}
    {#if matches.length}
      <table class="services-table">
        <thead><tr><th scope="col">Service</th><th scope="col">Current cluster</th><th scope="col">Lifecycle</th></tr></thead>
        <tbody>{#each matches as item}
          {@const name = serviceName(item)}
          {@const lifecycle = phase(item)}
          <tr>
            <td>
              <a class="service-link" href={servicePath(String(item.id))}>
                <strong>{name}</strong>
                {#if item.key && duplicateNames.has(name.toLowerCase()) && String(item.key).toLowerCase() !== name.toLowerCase()}<small>{item.key}</small>{/if}
              </a>
              {#if driftState(item) === 'drift'}<small class="drift-label">Drift detected</small>{/if}
            </td>
            <td><span class="cluster-ref">{item.current_cluster ? (clusterNames.get(String(item.current_cluster)) ?? (clusters ? 'Name unavailable' : 'Loading…')) : item.current_cluster === null ? 'Unassigned' : 'Unknown'}</span></td>
            <td><span class="phase-badge"><i class={'phase-dot phase-' + (phases.includes(lifecycle) ? lifecycle.toLowerCase() : 'unknown')}></i>{lifecycle}</span></td>
          </tr>
        {/each}</tbody>
      </table>
    {:else}<p class="section-state" role="status">No services match these filters.</p>{/if}
    <div class="directory-foot" aria-live="polite">{term || filter ? `${matches.length} of ${all.length}` : all.length} {all.length === 1 ? 'service' : 'services'}</div>
  {/if}
</section>
