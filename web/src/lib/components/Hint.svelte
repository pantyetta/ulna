<script lang="ts">
	/** `id` is for the `aria-describedby` of the control: screen readers need no button. */
	let { id, text }: { id: string; text: string } = $props();

	let button: HTMLButtonElement;
	let bubble: HTMLElement;

	const show = () => bubble.togglePopover({ force: true, source: button });
	const hide = () => bubble.hidePopover();
	// A finger comes and goes at once. It gets the text by a tap, like the keyboard by a key.
	const mouse = (action: () => void) => (event: PointerEvent) => {
		if (event.pointerType === 'mouse') action();
	};
</script>

<!-- Around both, so that the mouse can go from one to the other. -->
<span role="presentation" onpointerenter={mouse(show)} onpointerleave={mouse(hide)}>
	<button
		type="button"
		aria-label="説明"
		aria-describedby={id}
		bind:this={button}
		onclick={show}
		onblur={hide}
	>
		<i>i</i>
	</button><small {id} popover="auto" bind:this={bubble}>{text}</small>
</span>

<style>
	button {
		display: inline-grid;
		place-items: center;
		width: 24px;
		height: 24px;
		padding: 0;
		border: 0;
		/* Its middle at the middle of the text beside it. */
		vertical-align: 1px;
		cursor: help;
	}
	button:hover {
		text-decoration: none;
	}
	i {
		width: 16px;
		height: 16px;
		border: 1px solid currentColor;
		border-radius: 50%;
		color: var(--quiet);
		font:
			700 11px/14px system-ui,
			sans-serif;
	}
	/* The button is its anchor, because it is the source. */
	small {
		position-area: bottom span-right;
		position-try-fallbacks:
			flip-block,
			flip-inline,
			flip-block flip-inline;
		inset: auto;
		max-width: min(320px, calc(100vw - 32px));
		margin: 0;
		padding: 8px 12px;
		border: 1px solid var(--line);
		border-radius: var(--corner-menu);
		background: var(--raised);
		box-shadow: 0 4px 16px rgb(0 0 0 / 0.25);
		color: var(--text);
		font-weight: 400;
		white-space: normal;
	}
</style>
