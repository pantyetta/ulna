<script lang="ts">
	import { goto } from '$app/navigation';
	import type { Snippet } from 'svelte';
	import { ApiError } from '#lib/api/request.ts';
	import { describe } from '#lib/messages.ts';
	import { session } from '#lib/session.ts';

	interface Props {
		/** Returns where to go afterwards. */
		submit: (form: FormData) => Promise<string>;
		button: string;
		danger?: boolean;
		/** Adds a button that does nothing but this. */
		cancel?: () => void;
		/** Adds a button for this, away from the others. */
		remove?: () => void;
		children: Snippet;
	}
	let { submit, button, danger = false, cancel, remove, children }: Props = $props();

	let busy = $state(false);
	let problem = $state('');

	async function onsubmit(event: SubmitEvent & { currentTarget: HTMLFormElement }) {
		event.preventDefault();
		if (busy) return;
		busy = true;
		problem = '';
		try {
			const next = await submit(new FormData(event.currentTarget));
			// Also when it is this very page: show what is stored now. A step back
			// does not lead to a form that is done.
			await goto(next, { refreshAll: true, replace: true });
		} catch (caught) {
			if (!(caught instanceof ApiError)) throw caught;
			if (caught.status === 401) await goto(session.end());
			else problem = describe(caught.code, caught.message);
		} finally {
			busy = false;
		}
	}
</script>

<form {onsubmit}>
	{#if problem}<p class="bar bad" role="alert">{problem}</p>{/if}
	<p class="legend quiet" aria-hidden="true"><span class="mark">*</span> は必須項目です。</p>
	{@render children()}
	<div class="buttons">
		{#if remove}<button type="button" class="danger remove" onclick={remove}>削除</button>{/if}
		{#if cancel}<button type="button" onclick={cancel}>キャンセル</button>{/if}
		<button class={danger ? 'sure' : 'main'} disabled={busy}>{button}</button>
	</div>
</form>

<style>
	.remove {
		margin-right: auto;
	}
	.legend {
		margin: 0;
	}
	/* Only where a row has the mark, which is where its control is required. */
	form:not(:has(:global(.row .mark))) .legend {
		display: none;
	}
</style>
