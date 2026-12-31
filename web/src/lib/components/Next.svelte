<script lang="ts">
	import { page } from '$app/state';

	let { next }: { next: string | null } = $props();

	const link = (after: string | null) => {
		const query = new URLSearchParams(page.url.search);
		query.delete('done');
		if (after === null) query.delete('after');
		else query.set('after', after);
		return `?${query}`;
	};
</script>

<p>
	{#if page.url.searchParams.has('after')}<a href={link(null)}>先頭へ</a>{/if}
	{#if next !== null}<a class="next" href={link(next)}>次へ</a>{/if}
</p>

<style>
	p {
		display: flex;
	}
	.next {
		margin-left: auto;
	}
</style>
