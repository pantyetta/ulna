<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import type { Snippet } from 'svelte';
	import { over } from '#lib/over.ts';

	interface Props {
		title: string;
		/** What it is, if the title is only a name. */
		kind?: string;
		/** The list below, which is still there. */
		list: string;
		/** Gets what closes it. */
		children: Snippet<[() => void]>;
		/** Beside the title. */
		more?: Snippet;
	}
	let { title, kind, list, children, more }: Props = $props();

	const id = $props.id();
	let dialog: HTMLDialogElement;

	function open(element: HTMLDialogElement) {
		// Gives the focus to the title, if that can have it: there is something to read.
		element.showModal();
		if (!kind) element.querySelector('input')?.focus();
	}

	// Also after the Escape key. In place of the popup, so that a step back does not open it again.
	const onclose = () => goto(over(page.url, list), { replace: true, reset: false });
</script>

<svelte:head><title>{title} - ulna</title></svelte:head>

<dialog class="popup" aria-labelledby={id} bind:this={dialog} {@attach open} {onclose}>
	<div class="head">
		<!-- svelte-ignore a11y_no_noninteractive_tabindex (never more than -1) -->
		<h2 {id} tabindex={kind ? -1 : undefined}>
			{title}
			{#if kind}<small>{kind}</small>{/if}
		</h2>
		{@render more?.()}
	</div>
	{@render children(() => dialog.close())}
</dialog>

<style>
	.popup {
		width: 680px;
		max-width: calc(100vw - 32px);
	}
	.head {
		margin-bottom: 8px;
	}
	h2 {
		margin: 0 auto 0 0;
		outline: none;
	}
</style>
