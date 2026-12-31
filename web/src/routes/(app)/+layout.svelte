<script lang="ts">
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { ApiError } from '#lib/api/request.ts';
	import { logOut } from '#lib/api/session.ts';
	import { current, MENU } from '#lib/menu.ts';
	import { describe } from '#lib/messages.ts';
	import type { LayoutProps } from './$types';

	let { data, children }: LayoutProps = $props();

	let problem = $state('');

	async function leave() {
		try {
			await logOut();
		} catch (caught) {
			if (!(caught instanceof ApiError)) throw caught;
			// Do not pretend: others at this computer could still use it.
			if (caught.status !== 401) {
				problem = `ログアウトに失敗しました。${describe(caught.code, caught.message)}`;
				return;
			}
		}
		await goto('/login');
	}
</script>

<div class="frame">
	<header>
		<a class="name" href="/">ulna</a>
		<nav aria-label="メニュー">
			{#each MENU as { path, title } (path)}
				<a href={path} aria-current={current(page.url.pathname, path)}>{title}</a>
			{/each}
		</nav>
		<div>
			<span>{data.administrator.name}</span>
			<a href="/password">パスワード変更</a>
			<button onclick={leave}>ログアウト</button>
		</div>
	</header>
	<main>
		{#if problem}<p class="bar bad" role="alert">{problem}</p>{/if}
		{@render children()}
	</main>
</div>

<style>
	.frame {
		display: grid;
		grid-template-columns: 200px minmax(0, 1fr);
		min-height: 100vh;
	}
	/* Stays while the page scrolls, and scrolls by itself if the screen is too low for it. */
	header {
		position: sticky;
		top: 0;
		display: flex;
		flex-direction: column;
		height: 100dvh;
		overflow-y: auto;
		overscroll-behavior: contain;
		padding: 16px 0;
		border-right: 1px solid var(--line);
		background: #111;
		color: #fff;
	}
	header :focus-visible {
		outline-color: #8ab4ff;
		outline-offset: -3px;
	}
	.name {
		padding: 0 16px 16px;
		font-size: 20px;
		font-weight: 700;
	}
	header a {
		color: #fff;
		text-decoration: none;
	}
	header a:hover {
		text-decoration: underline;
	}
	nav a {
		display: block;
		padding: 8px 16px;
	}
	nav a[aria-current] {
		background: #fff;
		color: #111;
		font-weight: 700;
	}
	header div {
		display: grid;
		gap: 8px;
		margin-top: auto;
		padding: 16px 16px 0;
	}
	span {
		overflow: hidden;
		text-overflow: ellipsis;
	}
	button {
		border-color: #fff;
		color: #fff;
	}
	main {
		max-width: 1080px;
		padding: 24px 32px;
	}
	@media (max-width: 760px) {
		.frame {
			display: block;
		}
		header {
			position: static;
			height: auto;
			padding: 8px;
			border-right: 0;
			border-bottom: 1px solid var(--line);
		}
		.name {
			padding: 0 8px 4px;
		}
		nav {
			display: flex;
			flex-wrap: wrap;
		}
		nav a {
			padding: 4px 8px;
		}
		header div {
			grid-template-columns: minmax(0, 1fr) auto auto;
			align-items: center;
			padding: 8px 8px 0;
		}
		main {
			padding: 16px;
		}
	}
</style>
