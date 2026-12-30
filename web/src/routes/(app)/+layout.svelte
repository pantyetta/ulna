<script lang="ts">
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { ApiError } from '#lib/api/request.ts';
	import { logOut } from '#lib/api/session.ts';
	import { describe } from '#lib/messages.ts';
	import type { LayoutProps } from './$types';

	let { data, children }: LayoutProps = $props();

	const PAGES = [
		['/users', 'ユーザー'],
		['/devices', '端末'],
		['/clients', 'NAS(RADIUS)'],
		['/radsec-clients', 'NAS(RadSec)'],
		['/connections', '接続'],
		['/actions', '操作の記録'],
	] as const;
	const current = (path: string) =>
		page.url.pathname === path || page.url.pathname.startsWith(`${path}/`);

	let problem = $state('');

	async function leave() {
		try {
			await logOut();
		} catch (caught) {
			if (!(caught instanceof ApiError)) throw caught;
			// Do not pretend: others at this computer could still use it.
			if (caught.status !== 401) {
				problem = `ログアウトできていません。${describe(caught.code, caught.message)}`;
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
			{#each PAGES as [path, title] (path)}
				<a href={path} aria-current={current(path) ? 'page' : undefined}>{title}</a>
			{/each}
		</nav>
		<div>
			<span>{data.administrator.name}</span>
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
	header {
		display: flex;
		flex-direction: column;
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
			grid-template-columns: minmax(0, 1fr) auto;
			align-items: center;
			padding: 8px 8px 0;
		}
		main {
			padding: 16px;
		}
	}
</style>
