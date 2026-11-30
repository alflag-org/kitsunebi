<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import FileIcon from '@lucide/svelte/icons/file';
  import Folder from '@lucide/svelte/icons/folder';
  import StateMessage from './StateMessage.svelte';
  import { api, resourceLabel } from '../api';
  import { canRetryRead, operatorError } from '../state';
  import { surfacePath } from '../navigation';
  import type { StagedContent, StagedFile } from '../changePlan';
  import type { FileDiff, FileEntry, FileRead, JsonObject } from '../types';

  export let initialUnitId = '';
  export let units: JsonObject[] = [];
  export let onUnitChange: (id: string) => void = () => {};
  export let unsupported = false;
  export let csrfAvailable = false;
  export let sessionId = '';
  export let onStageContent: (bytes: number[], classification?: string) => Promise<StagedContent | undefined> = async () => undefined;
  export let onStagedFile: (file: StagedFile) => void = () => {};

  let path = '.';
  let files: FileEntry[] = [];
  let directory = '';
  let selected: FileEntry | undefined;
  let content = '';
  let readDigest = '';
  let protectedFile = false;
  let binary = false;
  let diff: FileDiff | undefined;
  let browseLoading = false;
  let readLoading = false;
  let readError: { message: string; retryable: boolean } | undefined;
  let saving = false;
  let error = '';
  let notice = '';
  let batch: File[] = [];
  let uploadInput: HTMLInputElement;
  let batchProgress = 0;
  let selection = 0;
  let directoryRequest = 0;
  let mounted = true;

  $: canStage = Boolean(sessionId && csrfAvailable && !unsupported);

  onMount(() => { void browse(); });
  onDestroy(() => {
    mounted = false;
    selection++;
    directoryRequest++;
  });

  function allowsContent(entry: FileEntry): boolean {
    return ['managed', 'mutable_config', 'artifact', 'generated'].includes(entry.classification.toLowerCase());
  }

  function isMetadata(mediaType: string): boolean {
    const mime = mediaType.split(';', 1)[0].trim().toLowerCase();
    return mime === 'application/vnd.kitsunebi.file-metadata' || mime === 'application/vnd.kitsunebi.secret-metadata';
  }

  function url(suffix: string, filePath: string): string {
    return `/execution-units/${encodeURIComponent(initialUnitId)}/files${suffix}?path=${encodeURIComponent(filePath)}`;
  }

  function resetEditor(file?: FileEntry) {
    selection++;
    selected = file;
    protectedFile = Boolean(file && !allowsContent(file));
    binary = false;
    content = '';
    readDigest = '';
    diff = undefined;
    readLoading = false;
    readError = undefined;
    notice = '';
    error = '';
  }

  async function browse() {
    if (!initialUnitId || unsupported || saving) return;
    const request = ++directoryRequest;
    const next = path || '.';
    resetEditor();
    files = [];
    directory = '';
    browseLoading = true;
    const result = await api<FileEntry[]>(url('', next));
    if (request !== directoryRequest) return;
    browseLoading = false;
    if (result.error) { error = operatorError(result.error); return; }
    directory = next;
    files = result.data ?? [];
  }

  async function openFile(file: FileEntry) {
    if (saving || unsupported) return;
    if (file.is_directory) { path = file.path; await browse(); return; }
    resetEditor(file);
    if (protectedFile) return;

    const request = selection;
    readLoading = true;
    const result = await api<FileRead>(url('/read', file.path));
    if (request !== selection) return;
    if (result.error || !result.data) {
      readError = result.error
        ? { message: operatorError(result.error), retryable: canRetryRead(result.error) }
        : { message: 'The file could not be read.', retryable: true };
    } else if (isMetadata(result.data.content_type)) {
      protectedFile = true;
    } else {
      const bytes = new Uint8Array(result.data.content);
      try {
        if (bytes.includes(0)) binary = true;
        else content = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
      } catch { binary = true; }
      if (!binary) {
        try {
          const hash = await crypto.subtle.digest('SHA-256', bytes);
          if (request !== selection) return;
          readDigest = [...new Uint8Array(hash)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
        } catch {
          if (request !== selection) return;
          error = 'The file could not be verified for editing. Open it again to retry.';
        }
      }
    }
    readLoading = false;
  }

  async function showDiff() {
    if (!selected) return;
    const request = selection;
    error = '';
    diff = undefined;
    const result = await api<FileDiff>(url('/diff', selected.path));
    if (request !== selection) return;
    if (result.error) error = operatorError(result.error);
    else diff = result.data;
  }

  async function download() {
    if (!selected || protectedFile) return;
    const file = selected;
    const request = selection;
    error = '';
    try {
      const response = await fetch(`/api/v1${url('/download', file.path)}`, { credentials: 'same-origin' });
      if (request !== selection) return;
      if (!response.ok) { error = operatorError({ status: response.status, message: '' }); return; }
      if (isMetadata(response.headers.get('content-type') ?? '')) {
        resetEditor(file);
        protectedFile = true;
        return;
      }
      const blob = await response.blob();
      if (request !== selection) return;
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = file.path.split('/').pop() || 'download';
      link.click();
      URL.revokeObjectURL(link.href);
    } catch {
      if (request === selection) error = 'Download failed. Check the connection and try again.';
    }
  }

  async function save() {
    if (!selected || !canStage || !readDigest || protectedFile || binary || saving) return;
    const stagedFile = { sessionId, path: selected.path, classification: selected.classification, expectedBeforeDigest: readDigest };
    saving = true;
    error = '';
    notice = '';
    try {
      const staged = await onStageContent([...new TextEncoder().encode(content)], stagedFile.classification);
      if (!staged) { error = 'Unable to stage this file.'; return; }
      onStagedFile({ ...stagedFile, content: staged });
      notice = `Staged ${stagedFile.path}.`;
    } finally { saving = false; }
  }

  function chooseFiles(input: HTMLInputElement) {
    batch = Array.from(input.files ?? []);
    batchProgress = 0;
    error = '';
    notice = '';
    if (batch.length > 120) {
      batch = [];
      input.value = '';
      error = 'Select up to 120 files at a time.';
    }
  }

  async function uploadBatch() {
    if (!canStage || saving || !batch.length) return;
    const targetSession = sessionId;
    const pending = batch;
    saving = true;
    error = '';
    notice = '';
    batchProgress = 0;
    try {
      for (const file of pending) {
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (!mounted || sessionId !== targetSession) return;
        const staged = await onStageContent([...bytes], 'mutable_config');
        if (!staged) { error = `Could not stage ${file.name}.`; return; }
        onStagedFile({ sessionId: targetSession, path: file.name, content: staged, classification: 'mutable_config' });
        batchProgress++;
        batch = batch.slice(1);
      }
      if (mounted) uploadInput.value = '';
      notice = `Staged ${batchProgress} ${batchProgress === 1 ? 'file' : 'files'}.`;
    } catch { error = 'The selected files could not be staged.'; }
    finally { saving = false; }
  }
</script>

<section class="files-workspace" aria-label="Execution unit files">
  {#if unsupported}
    <StateMessage title="File access unavailable for this target" />
  {:else}
    <form class="file-toolbar" onsubmit={(event) => { event.preventDefault(); void browse(); }}>
      <label>Execution Unit<select value={initialUnitId} disabled={saving} onchange={(event) => onUnitChange(event.currentTarget.value)}>
        {#each units as item}<option value={String(item.id)}>{resourceLabel(item)}</option>{/each}
      </select></label>
      <label>Directory<input bind:value={path} disabled={saving} placeholder="." autocomplete="off" /></label>
      <button class="quiet" disabled={browseLoading || !initialUnitId || saving}>{browseLoading ? 'Browsing…' : 'Browse'}</button>
    </form>
    {#if error}<StateMessage kind="error" title="File operation failed" detail={error} />{/if}
    {#if notice}<StateMessage kind="success" title={notice} />{/if}
    {#if browseLoading}<p class="section-state" role="status">Loading files…</p>{/if}
    {#if directory}
      <div class:files-layout={Boolean(selected)}>
        <div class="file-list panel">
          <div class="panel-head"><h3>{directory === '.' ? 'Root directory' : directory}</h3></div>
          {#if files.length}
            <div class="file-entry-list">
              {#each files as file}
                <button class:selected={file.path === selected?.path} class="file-entry" aria-pressed={file.path === selected?.path}
                  disabled={saving} onclick={() => openFile(file)}>
                  {#if file.is_directory}<Folder size={16} aria-hidden="true" />{:else}<FileIcon size={16} aria-hidden="true" />{/if}
                  <span><strong>{file.path.split('/').pop()}</strong>
                    <small>{file.is_directory ? 'Directory' : `${file.size.toLocaleString()} bytes`}</small>
                  </span>
                </button>
              {/each}
            </div>
          {:else}<p class="section-state">Empty directory.</p>{/if}
        </div>
        {#if selected}
          <div class="file-editor panel">
            <div class="panel-head"><h3>{selected.path}</h3></div>
            {#if readLoading}<p class="section-state" role="status">Loading file…</p>
            {:else if protectedFile}<p class="section-state">File contents are protected.</p>
            {:else if readError}<StateMessage kind="error" title="Could not read file" detail={readError.message}
              onRetry={readError.retryable ? () => { if (selected) void openFile(selected); } : undefined} />
            {:else}
              {#if binary}<p class="section-state">Binary file.</p>
              {:else}<textarea bind:value={content} aria-label="File content" rows="18" spellcheck="false" readonly={!canStage || !readDigest || saving}></textarea>{/if}
            {/if}
            {#if !readLoading && !readError}
              <div class="editor-actions">
                <button class="quiet" onclick={showDiff}>Compare with baseline</button>
                {#if !protectedFile}
                  <button class="quiet" onclick={download}>Download</button>
                  {#if canStage && !binary}<button class="primary" onclick={save} disabled={!readDigest || saving}>Stage in Change Session</button>{/if}
                {/if}
              </div>
              {#if diff}<div class="diff-result" role="status">{diff.before_digest == null ? 'No baseline recorded.' : diff.changed ? 'Changed since baseline.' : 'Matches baseline.'}</div>{/if}
            {/if}
          </div>
        {/if}
      </div>
    {/if}
    {#if canStage}
      <div class="upload-strip panel">
        <label>Files to stage<input type="file" multiple disabled={saving} bind:this={uploadInput}
          onchange={(event) => chooseFiles(event.currentTarget)} /></label>
        {#if saving && batchProgress}<progress aria-label="File staging" max={batch.length + batchProgress} value={batchProgress}></progress>{/if}
        <button class="primary" onclick={uploadBatch} disabled={!batch.length || saving}>Stage files</button>
      </div>
    {:else if !sessionId}
      <a class="text-link" href={surfacePath('Change sessions')}>Select a change session to stage files</a>
    {/if}
  {/if}
</section>
