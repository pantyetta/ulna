<script lang="ts">
	import { page } from '$app/state';
	import { NOTICE } from '#lib/messages.ts';

	const notice = $derived(NOTICE[page.url.searchParams.get('done') ?? '']);
</script>

{#if notice}<p class="bar" role="status">{notice}</p>{/if}
