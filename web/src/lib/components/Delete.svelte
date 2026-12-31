<script lang="ts">
	import type { Snippet } from 'svelte';
	import Form from './Form.svelte';

	interface Props {
		what: string;
		submit: () => Promise<string>;
		/** Has to take this away again: it asks for as long as it is there. */
		onclose: () => void;
		/** What it leads to. */
		children: Snippet;
	}
	let { what, submit, onclose, children }: Props = $props();

	const id = $props.id();
	let dialog: HTMLDialogElement;
</script>

<!-- The first button in it gets the focus, which is the harmless one. -->
<dialog
	aria-labelledby={id}
	bind:this={dialog}
	{@attach (element) => element.showModal()}
	{onclose}
>
	<h2 {id}>{what}を削除しますか?</h2>
	<Form {submit} button="削除" danger cancel={() => dialog.close()}>
		{@render children()}
	</Form>
</dialog>
