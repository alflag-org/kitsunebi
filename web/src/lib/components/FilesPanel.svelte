<script lang="ts">
  import { page } from '$app/state';
  import { api } from '../api';
  import { canRetryRead, operatorError } from '../errors';
  import type { ApiResult, FileEntry } from '../types';
  import FilePreview from './FilePreview.svelte';
  import ErrorAlert from './ErrorAlert.svelte';

  let { unitId }: { unitId: string } = $props();
  let filePath = $derived(page.url.searchParams.get('file') ?? '');
  let parent = $derived(filePath.split('/').slice(0, -1).join('/'));
  let directory = $derived(page.url.searchParams.get('directory') || parent || '.');
  let parts = $derived(directory === '.' ? [] : directory.split('/').filter(Boolean));
  let fileInDirectory = $derived(directory === (parent || '.') && filePath.split('/').every(part => part && part !== '.' && part !== '..'));
  let listing = $state.raw<Promise<ApiResult<FileEntry[]>>>();
  let request: AbortController | undefined;

  function load(unit: string, dir: string) {
    request?.abort();
    const controller = new AbortController();
    request = controller;
    listing = api<FileEntry[]>(`/execution-units/${encodeURIComponent(unit)}/files?path=${encodeURIComponent(dir)}`, { signal: controller.signal });
  }

  $effect(() => {
    load(unitId, directory);
    return () => request?.abort();
  });

  function href(dir: string, file?: string) {
    const url = new URL(page.url.href);
    if (!dir || dir === '.') url.searchParams.delete('directory');
    else url.searchParams.set('directory', dir);
    if (file) url.searchParams.set('file', file);
    else url.searchParams.delete('file');
    return url.pathname + url.search;
  }
</script>

<section aria-label="Server files">
  <nav aria-label="Directory">
    <ol class="breadcrumb">
      <li class="breadcrumb-item">
        {#if parts.length || filePath}<a href={href('.')}>Root directory</a>{:else}<span aria-current="page">Root directory</span>{/if}
      </li>
      {#each parts as part, i}
        <li class="breadcrumb-item text-break">
          {#if i < parts.length - 1 || filePath}<a href={href(parts.slice(0, i + 1).join('/'))}>{part}</a>
          {:else}<span aria-current="page">{part}</span>{/if}
        </li>
      {/each}
      {#if filePath}<li class="breadcrumb-item active text-break" aria-current="page">{filePath.split('/').at(-1)}</li>{/if}
    </ol>
  </nav>

  {#if listing}
    {#await listing}
      <p class="text-body-secondary" role="status">Loading files…</p>
    {:then result}
      {#if result.error}
        <ErrorAlert title="Unable to list files" detail={operatorError(result.error)}
          onRetry={canRetryRead(result.error) ? () => load(unitId, directory) : undefined} />
      {:else if filePath}
        {@const selected = fileInDirectory && result.data?.find((entry) => !entry.is_directory && entry.path === filePath)}
        {#if selected}
          {#key selected}<FilePreview {unitId} file={selected} />{/key}
        {:else}
          <p role="status">File unavailable in this directory.</p>
        {/if}
      {:else if result.data?.length}
        <div class="table-responsive">
          <table class="table table-hover align-middle">
            <caption class="visually-hidden">Directory contents</caption>
            <thead><tr><th scope="col">Name</th><th scope="col" class="text-end">Size</th></tr></thead>
            <tbody>
              {#each result.data as entry}
                {@const name = entry.path.split('/').filter(Boolean).at(-1)}
                <tr>
                  <td class="text-break"><a href={entry.is_directory ? href(entry.path) : href(directory, entry.path)}>{name}{entry.is_directory ? '/' : ''}</a></td>
                  <td class="text-end text-body-secondary text-nowrap">{entry.is_directory ? '—' : `${entry.size.toLocaleString()} B`}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {:else}
        <p class="text-body-secondary">Empty directory.</p>
      {/if}
    {:catch}
      <ErrorAlert title="Unable to list files" onRetry={() => load(unitId, directory)} />
    {/await}
  {:else}
    <p class="text-body-secondary" role="status">Loading files…</p>
  {/if}
</section>
