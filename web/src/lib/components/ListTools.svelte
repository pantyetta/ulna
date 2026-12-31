<script lang="ts">
	import { afterNavigate, beforeNavigate, goto, onNavigate } from '$app/navigation';
	import { page } from '$app/state';
	import { over } from '#lib/over.ts';
	import Hint from './Hint.svelte';

	/** What stands right above a list: `hint` says what is searched, `add` is where the button leads. */
	let { hint, add }: { hint: string; add: string } = $props();

	const PAUSE = 200;
	const id = $props.id();

	const searched = (url: { searchParams: Pick<URLSearchParams, 'get'> } | undefined) =>
		url?.searchParams.get('search') ?? '';
	const current = () => searched(page.url);
	let value = $state(current());
	let input = $state<HTMLInputElement>();
	let timer: ReturnType<typeof setTimeout> | undefined;
	let focused = false;

	function search() {
		clearTimeout(timer);
		timer = setTimeout(() => {
			const text = value.trim();
			if (text === current()) return;
			const query = text ? `?${new URLSearchParams({ search: text })}` : '';
			// One step back leads to where one was before, not to half a word.
			goto(page.url.pathname + query, { replace: true, reset: false });
		}, PAUSE);
	}

	// Someone who follows a link must not be brought back.
	beforeNavigate(() => clearTimeout(timer));
	// SvelteKit takes the focus away before it shows the next part. Who came here
	// while that was on its way goes on typing, so they get it back at once.
	onNavigate(() => {
		focused = document.activeElement === input;
	});
	function onblur() {
		if (focused) input?.focus();
		focused = false;
	}
	afterNavigate(({ from, type }) => {
		focused = false;
		// Typed, but not looked for yet.
		if (value.trim() !== searched(from?.url)) search();
		// Our own `goto` leaves out a space at the end, which has to stay.
		else if (type !== 'goto') value = current();
	});
</script>

<div class="head">
	<search>
		<label for={id}>検索</label>
		<Hint id="{id}-hint" text={hint} />
		<!-- Kana on their way to kanji are not what someone looks for. -->
		<input
			{id}
			aria-describedby="{id}-hint"
			type="search"
			autocomplete="off"
			spellcheck="false"
			bind:value
			bind:this={input}
			oninput={(event) => {
				if (!(event instanceof InputEvent && event.isComposing)) search();
			}}
			oncompositionend={search}
			{onblur}
		/>
	</search>
	<a class="button main" href={over(page.url, add)} data-sveltekit-reset="false">追加</a>
</div>

<style>
	search {
		flex: 1 1 200px;
		max-width: 320px;
		margin-right: auto;
	}
	label {
		font-size: 13px;
	}
	input {
		font-size: 15px;
	}
</style>
