<script lang="ts">
  export let title: string;
  export let detail = '';
  export let onRetry: (() => void) | undefined = undefined;
</script>

<div class="alert alert-danger" role="alert">
  <strong>{title}</strong>{#if detail}<div>{detail}</div>{/if}
  {#if onRetry}<button type="button" class="btn btn-secondary btn-sm mt-2" onclick={onRetry}>Retry</button>{/if}
</div>
