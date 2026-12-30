<script lang="ts">
	import type { Snippet } from 'svelte';
	import Form from './Form.svelte';

	interface Props {
		what: string;
		submit: () => Promise<string>;
		/** What it leads to. */
		children: Snippet;
	}
	let { what, submit, children }: Props = $props();

	const id = $props.id();
	let dialog: HTMLDialogElement;
</script>

<!-- The first button in it gets the focus, which is the harmless one. -->
<button class="danger" onclick={() => dialog.showModal()}>削除する</button>
<dialog bind:this={dialog} aria-labelledby={id}>
	<h2 {id}>{what}を削除しますか?</h2>
	<Form {submit} button="削除する" danger cancel={() => dialog.close()}>
		{@render children()}
	</Form>
</dialog>

<style>
	.danger {
		margin-top: 40px;
	}
</style>
