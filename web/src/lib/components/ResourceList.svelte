<script lang="ts">
  import type { Surface } from '../navigation';
  import { fieldValue, recordName, resourceView } from '../resourcePresentation';
  import { stateTone } from '../state';
  import type { JsonObject } from '../types';
  import StateMessage from './StateMessage.svelte';

  export let surface: Surface;
  export let title: string;
  export let showHeading = true;
  export let resources: JsonObject[] = [];
  export let loading = false;
  export let error = '';
  export let unsupported = false;
  export let selectedId = '';
  export let disabled = false;
  export let onSelect: (id: string) => void = () => {};
  export let onRetry: (() => void) | undefined = undefined;

  $: view = resourceView(surface);
  $: plural = surface === 'Access policies' ? 'policies' : surface === 'Plugins / mods' ? 'plugins or mods' : view.noun.toLowerCase() + 's';
  $: columns = view.columns.filter((field) => resources.some((item) => fieldValue(item, field) !== ''));
</script>

<section class="panel resource-list" aria-label={title}>
  {#if showHeading}
    <div class="panel-head"><h2>{title}</h2></div>
  {/if}
  {#if loading}
    <p class="section-state" role="status">Loading…</p>
  {:else if error}
    <StateMessage kind="error" title={unsupported ? 'Unavailable' : `Unable to load ${plural}`} detail={error} {onRetry} />
  {:else if !resources.length}
    <p class="section-state">No {plural} available.</p>
  {:else}
    <div class="table-wrap"><table>
      <thead><tr>
        <th scope="col">{view.noun}</th>
        {#each columns as [, label]}<th scope="col">{label}</th>{/each}
      </tr></thead>
      <tbody>{#each resources as item}
        <tr class:selected-row={String(item.id) === selectedId}>
          <td>
            <button class="row-link" id={`record-${item.id}`} {disabled} aria-pressed={String(item.id) === selectedId}
              onclick={() => onSelect(String(item.id))}>{recordName(surface, item)}</button>
          </td>
          {#each columns as field}
            <td><span class:cell-value={field[2] === 'status'} class={stateTone(item[field[0]])}>{fieldValue(item, field) || '—'}</span></td>
          {/each}
        </tr>
      {/each}</tbody>
    </table></div>
  {/if}
</section>
