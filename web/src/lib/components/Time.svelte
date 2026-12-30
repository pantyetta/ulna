<script lang="ts">
	let { at }: { at: string } = $props();

	const date = $derived(new Date(at));
	const format = new Intl.DateTimeFormat('ja-JP', { dateStyle: 'short', timeStyle: 'medium' });
</script>

<time datetime={at}>{format.format(date)}</time>
