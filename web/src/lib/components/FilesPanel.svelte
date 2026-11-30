<script lang="ts">
  import StateMessage from './StateMessage.svelte';
  import { api, resourceLabel } from '../api';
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
  let unitId = initialUnitId; let path = '.'; let files: FileEntry[] = []; let selectedPath = ''; let selectedClassification = 'unknown'; let content = ''; let contentType = 'text/plain'; let readDigest = ''; let diff: FileDiff | undefined; let browsedPath = ''; let browseLoading = false; let readLoading = false; let error = ''; let notice = ''; let batch: File[] = []; let batchProgress = 0; let stagedRef: StagedContent | undefined; let protectedMetadata = false;
  $: if (initialUnitId !== unitId) { unitId = initialUnitId; files = []; browsedPath = ''; selectedPath = ""; content = ""; readDigest = ""; }
  $: readOnlyClassification = !['managed', 'mutable_config', 'artifact', 'generated'].includes(selectedClassification.toLowerCase());
  function unitChanged(event: Event) { unitId = (event.currentTarget as HTMLSelectElement).value; files = []; browsedPath = ''; selectedPath = ""; onUnitChange(unitId); }
  function endpoint(suffix: string): string { return `/execution-units/${encodeURIComponent(unitId)}/files${suffix}`; }
  async function browse() {
    if (!unitId) { error = 'Select an execution unit.'; return; }
    const requestedPath = path || '.';
    browseLoading = true; error = ''; notice = '';
    const result = await api<FileEntry[]>(`${endpoint('')}?path=${encodeURIComponent(requestedPath)}`);
    if (result.error) error = result.error.message;
    else {
      files = result.data ?? [];
      browsedPath = requestedPath;
    }
    browseLoading = false;
  }
  async function read(filePath: string) { if (!unitId) return; selectedPath = filePath; selectedClassification = files.find((file) => file.path === filePath)?.classification || 'unknown'; protectedMetadata = false; content = ""; readDigest = ""; readLoading = true; error = ''; notice = ''; diff = undefined; const result = await api<FileRead>(`${endpoint('/read')}?path=${encodeURIComponent(filePath)}`); if (result.error) error = result.error.message; else if (result.data) { contentType = result.data.content_type; protectedMetadata = contentType.split(';', 1)[0].trim().toLowerCase() === 'application/vnd.kitsunebi.secret-metadata'; if (protectedMetadata) { selectedClassification = 'secret'; content = '[protected secret metadata; original content hidden by policy]'; readDigest = files.find((file) => file.path === filePath)?.digest || ''; } else { content = selectedClassification.toLowerCase() === 'secret' ? '[secret content hidden by policy]' : new TextDecoder().decode(new Uint8Array(result.data.content)); readDigest = await digest(result.data.content); } } readLoading = false; }
  async function showDiff() { if (!unitId || !selectedPath) return; const result = await api<FileDiff>(`${endpoint('/diff')}?path=${encodeURIComponent(selectedPath)}`); if (result.error) error = result.error.message; else diff = result.data; }
  async function download() { if (!unitId || !selectedPath || selectedClassification.toLowerCase() === 'secret') return; error = ''; try { const response = await fetch(`/api/v1${endpoint('/download')}?path=${encodeURIComponent(selectedPath)}`, { credentials: 'same-origin' }); if (!response.ok) { error = `Download failed (${response.status})`; return; } const responseType = (response.headers.get('content-type') ?? '').split(';', 1)[0].trim().toLowerCase(); if (responseType === 'application/vnd.kitsunebi.secret-metadata') { selectedClassification = 'secret'; protectedMetadata = true; contentType = responseType; content = '[protected secret metadata; original content hidden by policy]'; readDigest = files.find((file) => file.path === selectedPath)?.digest || ''; notice = 'Secret metadata is protected; the original file was not downloaded.'; return; } const blob = await response.blob(); const link = document.createElement('a'); link.href = URL.createObjectURL(blob); link.download = selectedPath.split('/').pop() || 'download'; link.click(); URL.revokeObjectURL(link.href); } catch { error = 'Controller is unreachable'; } }
  async function digest(bytes: number[]): Promise<string> { const hash = await crypto.subtle.digest('SHA-256', new Uint8Array(bytes)); return [...new Uint8Array(hash)].map((byte) => byte.toString(16).padStart(2, '0')).join(''); }
  async function save() {
    if (!sessionId || !csrfAvailable || readOnlyClassification || !selectedPath) { notice = 'Select an editable file and a Change Session before staging.'; return; }
    stagedRef = await onStageContent([...new TextEncoder().encode(content)], selectedClassification);
    if (!stagedRef) { error = 'Unable to stage this file.'; return; }
    onStagedFile({ sessionId, path: selectedPath, content: stagedRef, classification: selectedClassification, expectedBeforeDigest: readDigest });
    notice = `Staged ${selectedPath} (${stagedRef.size.toLocaleString()} bytes). Add it to a file change in Change sessions.`;
  }
  async function uploadBatch() {
    if (!sessionId || !csrfAvailable || unsupported) { notice = 'Select a Change Session before staging files.'; return; }
    error = ''; notice = ''; batchProgress = 0;
    for (const file of batch) {
      const contentRef = await onStageContent([...new Uint8Array(await file.arrayBuffer())], 'mutable_config');
      if (!contentRef) { error = `Could not stage ${file.name}.`; return; }
      onStagedFile({ sessionId, path: file.name, content: contentRef, classification: 'mutable_config' });
      batchProgress += 1;
    }
    notice = `Staged ${batchProgress} file${batchProgress === 1 ? '' : 's'} in the selected Change Session.`;
  }
</script>

<section class="files-workspace" aria-label="Execution unit files">
  {#if unsupported}<StateMessage title="File access unavailable for this target" />{/if}
  <div class="file-toolbar">
    <label>Execution Unit<select value={unitId} onchange={unitChanged}>
      <option value="">Select a target</option>
      {#each units as item}<option value={String(item.id)}>{resourceLabel(item)}</option>{/each}
    </select></label>
    <label>Directory<input bind:value={path} placeholder="." autocomplete="off" /></label>
    <button class="quiet" onclick={browse} disabled={browseLoading || !unitId || unsupported}>{browseLoading ? 'Browsing…' : 'Browse'}</button>
  </div>
  {#if error}<StateMessage kind="error" title="File operation failed" detail={error} />{/if}
  {#if notice}<StateMessage title={notice} />{/if}
  {#if !csrfAvailable}<StateMessage title="Read-only session" detail="Reload to enable file staging." />{/if}
  <div class:files-layout={Boolean(selectedPath)}>
    <div class="file-list panel">
      <div class="panel-head">
        <h3>{browsedPath || 'Directory contents'}</h3>
        {#if browsedPath && files.length}<span class="batch-count">{files.length > 120 ? `120 of ${files.length}` : files.length} {files.length === 1 ? 'entry' : 'entries'}</span>{/if}
      </div>
      {#if files.length}
        <div class="file-entry-list">
          {#each files.slice(0, 120) as file}
            <button class:selected={file.path === selectedPath} class="file-entry"
              onclick={() => { if (file.is_directory) { path = file.path; void browse(); } else void read(file.path); }}>
              <span class="file-kind">{file.is_directory ? 'directory' : file.classification}</span>
              <span><strong>{file.path}</strong><small>{file.size.toLocaleString()} bytes · {file.digest?.slice(0, 12) ?? 'digest not fetched'}</small></span>
            </button>
          {/each}
        </div>
      {:else}
        <p class="section-state">{browseLoading ? 'Loading files…' : browsedPath ? 'Empty directory.' : 'Choose a directory and select Browse.'}</p>
      {/if}
    </div>
    {#if selectedPath}
      <div class="file-editor panel">
        <div class="panel-head">
          <div><h3>{selectedPath}</h3>
            {#if !readLoading}<p>{contentType} · {readDigest ? readDigest.slice(0, 16) : 'digest unavailable'}</p>{/if}
          </div>
          <span class="safety-label">{selectedClassification} · {readOnlyClassification ? 'read-only' : 'editable'}</span>
        </div>
        {#if readLoading}
          <p class="section-state" role="status">Loading file…</p>
        {:else}
          {#if readOnlyClassification}
            <p class="disabled-reason">
              {protectedMetadata ? 'Secret metadata is protected. File contents are hidden.' : selectedClassification.toLowerCase() === 'secret' ? 'Secret file contents are hidden.' : 'This file classification is read-only.'}
            </p>
          {/if}
          <textarea bind:value={content} aria-label="File content" rows="18" spellcheck="false" disabled={readOnlyClassification}></textarea>
          <div class="editor-actions">
            <button class="quiet" onclick={showDiff}>View diff</button>
            <button class="quiet" onclick={download} disabled={selectedClassification.toLowerCase() === 'secret'}>Download</button>
            <button class="primary" onclick={save} disabled={!sessionId || !csrfAvailable || readOnlyClassification || readLoading || !readDigest || unsupported}>Stage in Change Session</button>
          </div>
          {#if stagedRef}<p class="muted-copy">Staged digest {stagedRef.digest} · {stagedRef.size.toLocaleString()} bytes</p>{/if}
          {#if diff}<div class="diff-result"><strong>{diff.changed ? 'Changed' : 'No change'}</strong><span>before {diff.before_digest ?? '—'} → after {diff.after_digest ?? '—'}</span></div>{/if}
        {/if}
      </div>
    {/if}
  </div>
  <div class="upload-strip panel">
    <label>Stage files<input type="file" multiple disabled={unsupported || !sessionId || !csrfAvailable}
      onchange={(event) => { batch = [...((event.currentTarget as HTMLInputElement).files ?? [])].slice(0, 120); }} /></label>
    {#if sessionId}<span>{batch.length}/120 selected</span>
    {:else}<span>Select a change session to stage files.</span>{/if}
    {#if batchProgress}<progress max={batch.length} value={batchProgress}>{batchProgress}/{batch.length}</progress>{/if}
    <button class="primary" onclick={uploadBatch} disabled={!batch.length || unsupported || !sessionId || !csrfAvailable}>Stage in Change Session</button>
  </div>
</section>
