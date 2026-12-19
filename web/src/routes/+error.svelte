<script lang="ts">
  import { page } from '$app/state';
</script>

<svelte:head><title>{page.status} · Kitsunebi</title></svelte:head>

<main class="container-lg py-4">
  <h1 class="h3 mb-3">{page.status === 404 ? 'Page not found' : 'Unable to open this page'}</h1>
  <a href="/">Servers</a>
</main>
