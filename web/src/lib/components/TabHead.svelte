<script lang="ts">
	import { page } from '$app/state';
	import { current, MENU } from '#lib/menu.ts';

	/** The title and the tabs of the entry of the menu at `path`. */
	let { path }: { path: string } = $props();

	const entry = $derived(MENU.find((one) => one.path === path));
</script>

<h1>{entry?.title}</h1>
<nav aria-label="{entry?.title}の種別">
	{#each entry?.tabs ?? [] as tab (tab.path)}
		<a href={tab.path} aria-current={current(page.url.pathname, tab.path)}>{tab.title}</a>
	{/each}
</nav>

<style>
	nav {
		display: flex;
		margin: 16px 0;
		border-bottom: 1px solid var(--rule);
	}
	nav a {
		margin-bottom: -1px;
		padding: 8px 16px;
		border-bottom: 3px solid transparent;
		color: var(--text);
		text-decoration: none;
	}
	nav a:hover {
		text-decoration: underline;
	}
	nav a[aria-current] {
		border-color: var(--accent);
		color: var(--accent);
		font-weight: 700;
	}
</style>
