<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { api } from '../api';
  import { canRetryRead, operatorError } from '../errors';
  import type { ApiError, ApiResult, FileDiff, FileEntry, FileRead } from '../types';
  import ErrorAlert from './ErrorAlert.svelte';

  export let unitId: string;
  export let file: FileEntry;

  type Preview = { text: string } | { binary: true } | { protected: true } | { error: ApiError };
  const lifetime = new AbortController();
  let preview: Promise<Preview> | undefined;
  let comparison: Promise<ApiResult<FileDiff>> | undefined;
  let downloadError = '';
  let downloading = false;

  function endpoint(action: string) {
    return `/execution-units/${encodeURIComponent(unitId)}/files/${action}?path=${encodeURIComponent(file.path)}`;
  }

  function metadata(type: string | null): boolean {
    const mime = type?.split(';', 1)[0].trim().toLowerCase();
    return mime === 'application/vnd.kitsunebi.file-metadata' || mime === 'application/vnd.kitsunebi.secret-metadata';
  }

  async function read(): Promise<Preview> {
    if (!['managed', 'mutable_config', 'artifact', 'generated'].includes(String(file.classification ?? '').toLowerCase())) return { protected: true };
    const { data, error } = await api<FileRead>(endpoint('read'), { signal: lifetime.signal });
    if (error) return { error };
    if (data?.path !== file.path) return { error: { status: 502, message: '' } };
    if (metadata(data.content_type)) return { protected: true };
    const bytes = new Uint8Array(data.content);
    if (bytes.includes(0)) return { binary: true };
    try {
      return { text: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes) };
    } catch { return { binary: true }; }
  }

  function load() {
    preview = read();
  }

  onMount(load);
  onDestroy(() => lifetime.abort());

  function compare() {
    comparison = api<FileDiff>(endpoint('diff'), { signal: lifetime.signal });
  }

  async function download() {
    if (downloading) return;
    downloadError = '';
    downloading = true;
    try {
      const response = await fetch('/api/v1' + endpoint('download'), {
        credentials: 'same-origin', redirect: 'error', signal: lifetime.signal
      });
      if (!response.ok) {
        downloadError = operatorError({ status: response.status, message: '' });
        return;
      }
      if (metadata(response.headers.get('content-type'))) {
        comparison = undefined;
        preview = Promise.resolve({ protected: true });
        return;
      }
      const disposition = response.headers.get('content-disposition')?.split(';', 1)[0].trim().toLowerCase();
      if (response.status !== 200 || disposition !== 'attachment') {
        downloadError = 'The controller did not return a file attachment.';
        return;
      }
      const blob = await response.blob();
      if (lifetime.signal.aborted) return;
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = file.path.split('/').at(-1) || 'download';
      link.click();
      URL.revokeObjectURL(link.href);
    } catch {
      if (!lifetime.signal.aborted) downloadError = 'Download failed. Check your connection and try again.';
    } finally { downloading = false; }
  }
</script>

{#if preview}
  {#await preview}
    <p class="text-body-secondary" role="status">Loading file…</p>
  {:then result}
    {#if 'error' in result}
      <ErrorAlert title="Could not read file" detail={operatorError(result.error)} onRetry={canRetryRead(result.error) ? load : undefined} />
    {:else if 'protected' in result}
      <p>File contents are protected.</p>
    {:else}
      {#if 'binary' in result}<p>Binary file.</p>
      {:else}<textarea aria-label="File content" class="form-control font-monospace bg-body-tertiary mb-3" readonly rows="18" spellcheck="false" value={result.text}></textarea>{/if}
      <div class="d-flex flex-wrap gap-2">
        <button class="btn btn-secondary" type="button" disabled={downloading} onclick={download}>Download</button>
        {#if !comparison}<button class="btn btn-secondary" type="button" onclick={compare}>Compare with baseline</button>{/if}
      </div>
    {/if}
  {:catch}
    <ErrorAlert title="Could not read file" onRetry={load} />
  {/await}
{/if}
{#if downloadError}<div class="alert alert-danger mt-3" role="alert">{downloadError}</div>{/if}
{#if comparison}
  <div class="mt-3">
    {#await comparison}
      <p class="text-body-secondary" role="status">Comparing…</p>
    {:then result}
      {#if result.error}<ErrorAlert title="Could not compare file" detail={operatorError(result.error)} onRetry={canRetryRead(result.error) ? compare : undefined} />
      {:else if result.data}<p role="status">{result.data.before_digest == null ? 'No baseline recorded.' : result.data.changed ? 'Changed since baseline.' : 'Matches baseline.'}</p>{/if}
    {:catch}
      <ErrorAlert title="Could not compare file" onRetry={compare} />
    {/await}
  </div>
{/if}
