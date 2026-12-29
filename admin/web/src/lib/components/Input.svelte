<script lang="ts">
	import type { HTMLInputAttributes } from 'svelte/elements';
	import Row from './Row.svelte';

	type Props = HTMLInputAttributes & { label: string; hint?: string; name: string };
	let { label, hint, value = '', ...rest }: Props = $props();
</script>

<Row {label} {hint}>
	{#snippet children(ties)}<input {...ties} {value} {...rest} />{/snippet}
</Row>
