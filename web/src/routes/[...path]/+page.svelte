<script lang="ts">
  import { invalidate } from '$app/navigation';
  import type { PageData } from './$types';
  import { serverTabs } from '../../lib/navigation';
  import { canRetryRead, operatorError } from '../../lib/errors';
  import ConsolePanel from '../../lib/components/ConsolePanel.svelte';
  import FilesPanel from '../../lib/components/FilesPanel.svelte';
  import LifecyclePanel from '../../lib/components/LifecyclePanel.svelte';
  import ErrorAlert from '../../lib/components/ErrorAlert.svelte';

  let { data }: { data: PageData } = $props();
  const server = $derived(data.servers.find(item => item.id === data.unitId));
  const heading = $derived(server?.name ?? 'Servers');
</script>

<svelte:head><title>{heading} · Kitsunebi</title></svelte:head>

<main id="main" class="container-lg py-4">
  {#if data.unitId}<a href="/" class="d-inline-block mb-3">← Servers</a>{/if}
  <h1 class="h3 mb-3 text-break">{heading}</h1>
  {#if data.problem}
    <ErrorAlert title="Unable to load servers" detail={operatorError(data.problem)}
      onRetry={canRetryRead(data.problem) ? () => invalidate('kitsunebi:servers') : undefined} />
  {:else if !data.unitId}
    {#if data.servers.length}
      <nav class="list-group" aria-label="Servers">
        {#each data.servers as item (item.id)}
          <a class="list-group-item list-group-item-action py-3 text-break"
            href={'/' + data.tab.path + '?unit=' + encodeURIComponent(item.id)}>{item.name}</a>
        {/each}
      </nav>
    {:else}
      <p class="text-body-secondary" role="status">No servers available.</p>
    {/if}
  {:else if !server}
    <ErrorAlert title="Server unavailable" detail="This server is outside your access scope or no longer exists." />
  {:else}
    <nav class="mb-4" aria-label="Server">
      <ul class="nav nav-tabs">
        {#each serverTabs as tab}
          <li class="nav-item">
            <a href={'/' + tab.path + '?unit=' + encodeURIComponent(server.id)}
              class="nav-link" class:active={data.tab.path === tab.path}
              aria-current={data.tab.path === tab.path ? 'page' : undefined}>{tab.label}</a>
          </li>
        {/each}
      </ul>
    </nav>
    {#key data.unitId}
      {#if data.tab.path === 'console'}<ConsolePanel unitId={server.id} />
      {:else if data.tab.path === 'files'}<FilesPanel unitId={server.id} />
      {:else}<LifecyclePanel unitId={server.id} />{/if}
    {/key}
  {/if}
</main>
