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
		children: Snippet;
	}
	let { submit, button, danger = false, cancel, children }: Props = $props();

	let busy = $state(false);
	let problem = $state('');

	async function onsubmit(event: SubmitEvent & { currentTarget: HTMLFormElement }) {
		event.preventDefault();
		if (busy) return;
		busy = true;
		problem = '';
		try {
			const next = await submit(new FormData(event.currentTarget));
			// Also when it is this very page: show what is stored now.
			await goto(next, { refreshAll: true });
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
	{@render children()}
	<div class="buttons">
		{#if cancel}<button type="button" onclick={cancel}>やめる</button>{/if}
		<button class={danger ? 'sure' : 'main'} disabled={busy}>{button}</button>
	</div>
</form>
