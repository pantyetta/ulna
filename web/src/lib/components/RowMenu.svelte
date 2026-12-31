<script lang="ts">
	/** The last cell of a row: what can be done with `name`. */
	let { name, href, remove }: { name: string; href: string; remove: () => void } = $props();

	const id = $props.id();
	let menu: HTMLElement;

	// First of all, so that the focus is back on the button when what opens next is closed.
	const close = () => menu.hidePopover();
</script>

<td class="tools">
	<button type="button" aria-label="{name}の操作" popovertarget={id}>
		<svg viewBox="0 0 16 16" width="16" height="16" fill="currentColor" aria-hidden="true">
			<circle cx="2" cy="8" r="1.5" /><circle cx="8" cy="8" r="1.5" /><circle
				cx="14"
				cy="8"
				r="1.5"
			/>
		</svg>
	</button>
	<div {id} popover="auto" bind:this={menu}>
		<a {href} onclick={close}>閲覧</a>
		<button
			type="button"
			class="danger"
			onclick={() => {
				close();
				remove();
			}}
		>
			削除
		</button>
	</div>
</td>

<style>
	[popovertarget] {
		display: inline-grid;
		place-items: center;
		width: 32px;
		height: 28px;
		padding: 0;
		border-color: transparent;
		border-radius: var(--corner-small);
		vertical-align: middle;
	}
	[popovertarget]:hover {
		border-color: var(--line);
	}
	/* The button is its anchor, because it opens it. */
	div {
		position-area: bottom span-left;
		position-try-fallbacks: flip-block;
		inset: auto;
		min-width: 120px;
		margin: 0;
		padding: 4px 0;
		border: 1px solid var(--line);
		border-radius: var(--corner-menu);
		background: var(--raised);
		box-shadow: 0 4px 16px rgb(0 0 0 / 0.25);
	}
	div > * {
		display: block;
		width: 100%;
		height: auto;
		padding: 6px 16px;
		border: 0;
		font-weight: 400;
		text-align: left;
		text-decoration: none;
	}
	a {
		color: var(--text);
	}
	div > :hover {
		text-decoration: underline;
	}
	div > :focus-visible {
		outline-offset: -3px;
	}
</style>
