<script lang="ts">
	import { page } from '$app/state';
	import type { List } from '#lib/list.ts';
	import { over } from '#lib/over.ts';
	import Delete from './Delete.svelte';

	/** Asks whether to delete `name` from `list`, as soon as there is a name. */
	let { list, name = $bindable() }: { list: List; name: string | undefined } = $props();
</script>

{#if name !== undefined}
	<Delete
		what={name}
		submit={async () => {
			if (name !== undefined) await list.remove(name);
			// The list stays where it is, and would keep the question.
			name = undefined;
			return over(page.url, list.path, 'deleted');
		}}
		onclose={() => (name = undefined)}
	>
		{list.effect}
	</Delete>
{/if}
