<script lang="ts">
	import type { Snippet } from 'svelte';

	interface Props {
		label: string;
		hint?: string;
		/** Gets what ties the control to its label and hint. */
		children: Snippet<[{ id: string; 'aria-describedby': string | undefined }]>;
	}
	let { label, hint, children }: Props = $props();

	const id = $props.id();
</script>

<div class="row">
	<label for={id}>{label}</label>
	<div>
		{@render children({ id, 'aria-describedby': hint ? `${id}-hint` : undefined })}
		{#if hint}<small id="{id}-hint">{hint}</small>{/if}
	</div>
</div>
