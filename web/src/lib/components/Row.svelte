<script lang="ts">
	import type { Snippet } from 'svelte';
	import Hint from './Hint.svelte';

	interface Props {
		label: string;
		hint?: string;
		required?: boolean;
		/** Gets what ties the control to its label and hint. */
		children: Snippet<[{ id: string; 'aria-describedby': string | undefined }]>;
	}
	let { label, hint, required = false, children }: Props = $props();

	const id = $props.id();
</script>

<div class="row">
	<div>
		<label for={id}>{label}</label>
		<!-- The control itself says so to screen readers. -->
		{#if required}<span class="mark" aria-hidden="true">*</span>{/if}
		{#if hint}<Hint id="{id}-hint" text={hint} />{/if}
	</div>
	<div>
		{@render children({ id, 'aria-describedby': hint ? `${id}-hint` : undefined })}
	</div>
</div>
