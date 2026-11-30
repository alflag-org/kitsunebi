<script lang="ts">
  import { onMount } from 'svelte';
  import Menu from '@lucide/svelte/icons/menu';
  import Navigation from './lib/components/Navigation.svelte';
  import ServiceOverview from './lib/components/ServiceOverview.svelte';
  import { api, bindingMatchesScope, changeMutationPayload, collection, mutationHeaders, resourceValue, session, sha256Json, stageSessionContent, strongSessionVersionTag } from './lib/api';
  import { canRetryRead, isUnsupportedError, operatorError } from './lib/state';
  import { recordName } from './lib/resourcePresentation';
  import type { ApiError, JsonObject } from './lib/types';
  import type { StagedFile } from './lib/changePlan';
  import StateMessage from './lib/components/StateMessage.svelte';
  import ResourceList from './lib/components/ResourceList.svelte';
  import ResourceDetail from './lib/components/ResourceDetail.svelte';
  import LifecyclePanel from './lib/components/LifecyclePanel.svelte';
  import ChangePanel from './lib/components/ChangePanel.svelte';
  import OperationsPanel from './lib/components/OperationsPanel.svelte';
  import ConsolePanel from './lib/components/ConsolePanel.svelte';
  import FilesPanel from './lib/components/FilesPanel.svelte';
  import { servicePath, surfacePath, type Surface } from './lib/navigation';

  export let initialActive: Surface = 'Dashboard';

  export let serviceId = '';
  let mounted = false;
  let drawer: HTMLDialogElement;
  let unitBusy = false;
  const endpoints: Record<Surface, string> = {
    Dashboard: '/services', Services: '/services', 'Service detail': '/services', Clusters: '/clusters', 'Cluster revisions': '/cluster-revisions', 'Execution units': '/execution-units', Worlds: '/worlds', 'Proxy pools': '/proxy-pools', 'Proxy instances': '/proxy-instances', 'External endpoints': '/endpoints', Console: '/execution-units', Files: '/execution-units', 'File diff': '/execution-units', Artifacts: '/artifacts', 'Plugins / mods': '/artifacts', 'Change sessions': '/change-sessions', Operations: '/operations', 'Backups / restore': '/backups', 'Access policies': '/access-policies', 'Lifecycle / decisions': '/services', Audit: '/audit-events'
  };
  let active: Surface = initialActive;
  function isDirectory(surface: Surface, id: string) {
    return surface === 'Dashboard' || surface === 'Services' || surface === 'Lifecycle / decisions' || (surface === 'Service detail' && !id);
  }
  $: directoryView = isDirectory(active, selectedServiceId);
  $: pageTitle = directoryView ? 'Services' : active === 'File diff' ? 'Files'
    : active === 'Service detail' && detailResource ? recordName(active, detailResource) : active;
  let loading = true;
  let error = '';
  let activeUnsupported = false;
  let readRetryable = false;
  let referenceError = '';
  let referenceRetryable = false;
  let csrfToken = '';
  let sessionBusy = false;
  let sessionError: ApiError | undefined;
  $: needsSession = ['Change sessions', 'Execution units', 'Console'].includes(active)
    || ((active === 'Files' || active === 'File diff') && Boolean(fileSession));
  let resources: JsonObject[] = [];
  let selectedResourceId = '';
  let selectedServiceId = '';
  let selectedUnitId = '';
  let selectedChangeId = '';
  let changeSessions: JsonObject[] = [];
  let changeServices: JsonObject[] = [];
  let changeClusters: JsonObject[] = [];
  let changeBindings: JsonObject[] = [];
  let stagedFiles: StagedFile[] = [];
  let detailResource: JsonObject | undefined;
  let actionBusy = false;
  let actionMessage = '';
  let actionKind: 'success' | 'error' = 'error';
  let staleSession = false;
  let editorRevision = 0;
  let integrationStatus: Record<string, string> = {};
  let requestController: AbortController | null = null;
  function setAction(message = '', kind: 'error' | 'success' = 'error') {
    actionMessage = message;
    actionKind = kind;
    staleSession = false;
  }

  function endpointFor(surface: Surface): string {
    if (surface === 'Service detail' && selectedServiceId) return `/services/${encodeURIComponent(selectedServiceId)}`;
    return endpoints[surface];
  }
  function isAbort(cause: unknown): boolean { return cause instanceof Error && cause.name === 'AbortError'; }

  async function observeIntegrations(signal: AbortSignal) {
    const result = await api<JsonObject>('/health/providers', { signal });
    if (signal.aborted || result.error?.status === 403 || result.error?.status === 401) return;
    integrationStatus = Object.fromEntries(['backup', 'monitoring'].map((name) => [
      name, result.error ? 'unavailable' : String((result.data?.[name] as JsonObject | undefined)?.status ?? 'unknown')
    ]));
  }

  async function initializeSession() {
    if (sessionBusy || csrfToken) return;
    sessionBusy = true;
    sessionError = undefined;
    try {
      const result = await session();
      csrfToken = result.data?.csrf_token ?? '';
      if (!csrfToken) sessionError = result.error ?? { status: 502, message: 'Session unavailable' };
    } finally {
      sessionBusy = false;
    }
  }

  async function loadActive() {
    requestController?.abort();
    const controller = new AbortController();
    requestController = controller;
    loading = true;
    activeUnsupported = false;
    readRetryable = referenceRetryable = false;
    referenceError = '';
    error = '';
    resources = [];
    detailResource = undefined;
    setAction();
    integrationStatus = {};
    try {
      if (['Backups / restore', 'Proxy pools', 'Proxy instances'].includes(active)) {
        void observeIntegrations(controller.signal).catch((cause) => { if (!isAbort(cause)) throw cause; });
      }
      if (active === 'Change sessions') {
        const [sessions, services, clusters, bindings] = await Promise.all([api<unknown>('/change-sessions', { signal: controller.signal }), api<unknown>('/services', { signal: controller.signal }), api<unknown>('/clusters', { signal: controller.signal }), api<unknown>('/execution-units', { signal: controller.signal })]);
        if (controller.signal.aborted) return;
        if (sessions.error) {
          error = operatorError(sessions.error);
          activeUnsupported = isUnsupportedError(sessions.error);
          readRetryable = canRetryRead(sessions.error);
        }
        changeSessions = resources = collection<JsonObject>(sessions.data);
        const missing = [services.error, clusters.error, bindings.error].find((failure) => failure !== undefined);
        if (missing) {
          referenceError = operatorError(missing);
          referenceRetryable = canRetryRead(missing);
        }
        changeServices = services.error ? [] : collection<JsonObject>(services.data);
        changeClusters = clusters.error ? [] : collection<JsonObject>(clusters.data);
        changeBindings = bindings.error ? [] : collection<JsonObject>(bindings.data);
        if (!sessions.error && !resources.some((item) => String(item.id) === selectedChangeId)) selectedChangeId = '';
      } else {
        const result = await api<unknown>(endpointFor(active), { signal: controller.signal });
        if (controller.signal.aborted) return;
        if (result.error) {
          error = operatorError(result.error);
          readRetryable = canRetryRead(result.error);
          activeUnsupported = isUnsupportedError(result.error);
        } else if (active === 'Service detail' && selectedServiceId) {
          detailResource = result.data as JsonObject;
        } else {
          const items = collection<JsonObject>(result.data);
          resources = items;
          if (active === 'Execution units' && selectedServiceId) {
            resources = items.filter((item) => item.service_id === selectedServiceId);
          } else if (active === 'Plugins / mods') {
            resources = items.filter((item) => ['plugin', 'mod'].includes(String(item.kind).toLowerCase()));
          }
          if (['Execution units', 'Console', 'Files', 'File diff'].includes(active) &&
              !resources.some((item) => String(item.id) === selectedUnitId)) {
            selectedUnitId = String(resources[0]?.id ?? '');
          }
        }
      }
    } catch (cause) { if (!isAbort(cause)) { error = 'Cannot reach the controller.'; readRetryable = true; } }
    finally { if (requestController === controller) { loading = false; } }
  }

  function openSurface(next: Surface, id: string) {
    requestController?.abort();
    drawer?.close();
    active = next;
    selectedServiceId = next === 'Service detail' || next === 'Execution units' ? id : '';
    selectedResourceId = '';
    setAction();
    error = '';
    unitBusy = false;
    if (!isDirectory(next, id)) {
      void loadActive();
    }
  }
  $: if (mounted) openSurface(initialActive, serviceId);
  $: if (mounted && needsSession) void initializeSession();
  $: currentSession = changeSessions.find((item) => String(item.id) === selectedChangeId);
  $: currentUnit = resources.find((item) => String(item.id) === selectedUnitId);
  $: targetCluster = String(resourceValue(currentSession ?? {}, 'target_cluster', 'cluster_id') ?? '');
  $: sessionService = String(currentSession?.service_id ?? changeClusters.find((cluster) => String(cluster.id) === targetCluster)?.service_id ?? '');
  $: fileSession = (active === 'Files' || active === 'File diff') && currentUnit && currentSession &&
    String(currentSession.state).toLowerCase() === 'editing' && currentSession.version &&
    sessionService && targetCluster && bindingMatchesScope(currentUnit, sessionService, targetCluster) ? currentSession : undefined;
  $: selectedRecord = resources.find((item) => String(item.id) === selectedResourceId);

  async function beginChangeSession(serviceId: string, clusterId: string) {
    if (!csrfToken || actionBusy) return;
    const origin = requestController;
    actionBusy = true; setAction();
    const headers = new Headers({ 'Idempotency-Key': crypto.randomUUID(), 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken });
    const result = await api<JsonObject>('/change-sessions', { method: 'POST', headers, body: JSON.stringify({ service_id: serviceId, cluster_id: clusterId }) });
    actionBusy = false;
    if (origin !== requestController || active !== 'Change sessions') return;
    if (result.error) setAction(operatorError(result.error));
    else if (!result.data?.id) setAction('The controller did not confirm the new session.');
    else {
      selectedChangeId = String(result.data.id);
      await loadActive();
      if (active === 'Change sessions') setAction('Change session started.', 'success');
    }
  }

  async function performChangeAction(id: string, command: string, input: JsonObject): Promise<JsonObject | undefined> {
    if (!csrfToken || actionBusy) return;
    const origin = requestController;
    const payload = changeMutationPayload(command, input);
    const session = resources.find((resource) => String(resource.id) === id);
    const version = String(session?.version ?? '');
    if (command === 'plan' && !/^[1-9]\d*$/.test(version)) {
      setAction('Reload the session to get its current version.');
      staleSession = true;
      return;
    }
    actionBusy = true;
    let result;
    try {
      const requestHash = await sha256Json(payload);
      if (origin !== requestController || active !== 'Change sessions' || id !== selectedChangeId) return;
      const ifMatch = command === 'plan' ? strongSessionVersionTag(version) : String(input.plan_hash || requestHash);
      const headers = mutationHeaders(requestHash, ifMatch, crypto.randomUUID(), csrfToken);
      headers.set('Content-Type', 'application/json');
      setAction();
      result = await api<JsonObject>(`/change-sessions/${encodeURIComponent(id)}/${command}`, {
        method: 'POST', headers, body: JSON.stringify({
          command, action: 'change', request_hash: requestHash,
          expires_at: command === 'plan' ? input.expires_at : Math.floor(Date.now() / 1000) + 1800,
          target_revision: null, payload
        })
      });
    } finally {
      actionBusy = false;
    }
    if (origin !== requestController || active !== 'Change sessions' || id !== selectedChangeId) return;
    if (result.error) {
      if (result.error.status === 409 || result.error.status === 412) {
        setAction('The session changed. Reload it before planning again.');
        staleSession = true;
      } else setAction(operatorError(result.error));
      return;
    }
    if (!result.data || (command === 'plan' || command === 'approve' ? !result.data.plan_id || !result.data.plan_hash : !result.data.id)) {
      setAction('The controller did not confirm the change.');
      return;
    }
    const status = String(result.data.status ?? '').toLowerCase().replace(/^rolled_?back$/, 'rolled back');
    const knownStatuses = ['planned', 'running', 'queued', 'applying', 'verifying', 'verified', 'accepted', 'rolled back', 'failed', 'aborted'];
    const message = command === 'plan' ? 'Plan ready for approval.' : command === 'approve' ? 'Plan approved.'
      : knownStatuses.includes(status) ? `Operation status: ${status}.` : 'Operation submitted.';
    await loadActive();
    if (active !== 'Change sessions' || id !== selectedChangeId) return;
    setAction(message, ['failed', 'aborted'].includes(status) ? 'error' : 'success');
    return result.data;
  }

  function reloadSession() {
    editorRevision += 1;
    void loadActive();
  }

  async function stageContent(sessionId: string, bytes: number[], classification = 'mutable_config') {
    if (!csrfToken || !currentSession || String(currentSession.id) !== sessionId) return;
    const version = String(currentSession.version ?? '');
    if (!/^[1-9]\d*$/.test(version)) return;
    const result = await stageSessionContent(sessionId, bytes, csrfToken, version, classification);
    if (result.error) {
      setAction(operatorError(result.error));
      return;
    }
    return result.data;
  }
  function recordStagedFile(file: StagedFile) {
    stagedFiles = [...stagedFiles.filter((item) => !(item.sessionId === file.sessionId && item.path === file.path)), file];
  }
  onMount(() => {
    mounted = true;
    const desktop = window.matchMedia('(min-width: 52.01rem)');
    const closeDrawer = () => { if (desktop.matches) drawer.close(); };
    desktop.addEventListener('change', closeDrawer);
    return () => {
      requestController?.abort();
      desktop.removeEventListener('change', closeDrawer);
    };
  });
</script>

<svelte:head><title>{pageTitle} · Kitsunebi</title><meta name="description" content="MCPlayNetwork service operations" /></svelte:head>
<a class="skip" href="#main">Skip to content</a>
<div class="shell">
  <aside class="sidebar"><Navigation {active} /></aside>
  <dialog class="drawer" aria-label="Workspace navigation" bind:this={drawer}>
    <Navigation {active} onClose={() => drawer.close()} />
  </dialog>
  <main id="main" class="main" tabindex="-1">
    <div class="content">
      <header class="page-heading">
        <div class="page-title">
          <button class="menu icon-control" aria-label="Open navigation" aria-haspopup="dialog" onclick={() => drawer.showModal()}><Menu size={20} /></button>
          <h1>{pageTitle}</h1>
        </div>
      </header>
      {#if needsSession && sessionError}
        <StateMessage kind="error" title="Operator session unavailable" detail={operatorError(sessionError)} onRetry={canRetryRead(sessionError) ? initializeSession : undefined} />
      {/if}
      {#if directoryView}
        {#if active === 'Lifecycle / decisions'}<a class="text-link" href={surfacePath('Change sessions')}>Plan a lifecycle transition →</a>{/if}
        <ServiceOverview />
      {:else}
        {#if !error && active === 'Backups / restore' && integrationStatus.backup === 'not_configured'}
          <StateMessage title="Backup provider not configured" detail="Backup creation and restore are unavailable." />
        {:else if !error && ['Proxy pools', 'Proxy instances'].includes(active) && integrationStatus.monitoring === 'not_configured'}
          <StateMessage title="Connection monitoring not configured" detail="Proxy rollout requires connection-drain evidence." />
        {:else if !error && integrationStatus.backup === 'unavailable' && active === 'Backups / restore'}
          <StateMessage title="Backup provider status unavailable" />
        {:else if !error && integrationStatus.monitoring === 'unavailable' && ['Proxy pools', 'Proxy instances'].includes(active)}
          <StateMessage title="Connection monitoring status unavailable" />
        {/if}
        {#if active === 'Change sessions'}
          {#if actionMessage}<StateMessage kind={actionKind} title={actionMessage} onRetry={staleSession ? reloadSession : undefined} retryLabel="Reload session" />{/if}
          {#key editorRevision}
            <ChangePanel {referenceError} {resources} services={changeServices} clusters={changeClusters} bindings={changeBindings} {stagedFiles}
              selectedId={selectedChangeId} {loading} {error} unsupported={activeUnsupported} csrfAvailable={Boolean(csrfToken)}
              onRetry={(error ? readRetryable : referenceRetryable) ? loadActive : undefined} busy={actionBusy} onSelect={(id) => { selectedChangeId = id; setAction(); }} onBegin={beginChangeSession} onAction={performChangeAction}
              onStageContent={(bytes, classification) => stageContent(selectedChangeId, bytes, classification)} />
          {/key}
        {:else if active === 'Operations'}
          <OperationsPanel onRetry={readRetryable ? loadActive : undefined} {resources} {loading} {error} unsupported={activeUnsupported} />
        {:else if active === 'Service detail' && selectedServiceId}
          {#if detailResource}
            <div class="detail-actions"><a class="quiet" href={`${surfacePath('Execution units')}?service=${encodeURIComponent(selectedServiceId)}`}>View execution units →</a></div>
          {/if}
          <ResourceDetail surface={active} onRetry={readRetryable ? loadActive : undefined} title="Service configuration" resource={detailResource} {loading} {error} unsupported={activeUnsupported} backHref={surfacePath('Services')} />
        {:else if active === 'Files' || active === 'File diff' || active === 'Console'}
          {#if loading}<p class="section-state" role="status">Loading execution units…</p>
          {:else if error}<StateMessage kind="error" title="Execution units unavailable" detail={error} onRetry={readRetryable ? loadActive : undefined} />
          {:else if !resources.length}<p class="section-state">No execution units in your access scope.</p>
          {:else if active === 'Console'}
            {#key selectedUnitId}<ConsolePanel units={resources} {selectedUnitId} {csrfToken} onUnitChange={(id) => selectedUnitId = id} />{/key}
          {:else}
            {#key selectedUnitId}<FilesPanel units={resources} initialUnitId={selectedUnitId} sessionId={String(fileSession?.id ?? '')}
              onUnitChange={(id) => selectedUnitId = id} csrfAvailable={Boolean(csrfToken)}
              onStageContent={(bytes, classification) => stageContent(String(fileSession?.id ?? ''), bytes, classification)} onStagedFile={recordStagedFile} />{/key}
          {/if}
        {:else if active === 'Execution units'}
          {#if selectedServiceId}<a class="back-link" href={servicePath(selectedServiceId)}>← Back to service</a>{/if}
          <ResourceList surface={active} onRetry={readRetryable ? loadActive : undefined} title={selectedServiceId ? 'Targets for this service' : 'Available targets'} {resources} {loading} {error} unsupported={activeUnsupported}
            selectedId={selectedUnitId} disabled={unitBusy} onSelect={(id) => selectedUnitId = id} />
          {#if !loading && !error && resources.length}
            {#key selectedUnitId}<LifecyclePanel units={resources} bind:unit={selectedUnitId} bind:busy={unitBusy} {csrfToken} />{/key}
          {/if}
        {:else}
          <ResourceList surface={active} title={active} showHeading={false} onRetry={readRetryable ? loadActive : undefined}
            {resources} {loading} {error} unsupported={activeUnsupported} selectedId={selectedResourceId}
            onSelect={(id) => selectedResourceId = id} />
          {#if selectedRecord}<ResourceDetail surface={active} onRetry={readRetryable ? loadActive : undefined} title="Selected record" resource={selectedRecord} onBack={() => selectedResourceId = ''} />{/if}
        {/if}
      {/if}
    </div>
  </main>
</div>
