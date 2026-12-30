<script lang="ts">
	import Next from '#lib/components/Next.svelte';
	import Time from '#lib/components/Time.svelte';
	import { ACTION, FIELD, KIND } from '#lib/messages.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();

	/** What was refused, and why, in the words of the server. */
	const result = (code: string | null) => {
		if (code === 'ok') return '済み';
		return code === null ? '不明(途中で止まった)' : `できなかった(${code})`;
	};
</script>

<svelte:head><title>操作の記録 - ulna</title></svelte:head>

<div class="head"><h1>操作の記録</h1></div>
<p class="quiet">新しい順です。パスワードなどの値は残していません。</p>
<form class="filter" method="GET">
	<label>管理者<input name="administrator" value={data.administrator ?? ''} /></label>
	<button class="main">絞る</button>
</form>

{#if data.items.length}
	<div class="scroll">
		<table>
			<thead>
				<tr>
					<th>日時</th><th>管理者</th><th>操作</th><th>対象</th><th>結果</th><th>項目</th>
					<th>接続元</th>
				</tr>
			</thead>
			<tbody>
				{#each data.items as action (action.id)}
					<tr>
						<td><Time at={action.at} /></td>
						<td>{action.administrator}</td>
						<td>{ACTION[action.action] ?? action.action}</td>
						<td>
							{#if action.kind !== 'login'}
								{KIND[action.kind] ?? action.kind}
								{action.name || 'すべて'}
							{/if}
						</td>
						<td class={{ failed: action.result !== 'ok' }}>{result(action.result)}</td>
						<td class="fields">
							{action.fields.map((field) => FIELD[field] ?? field).join('、')}
						</td>
						<td class="mono">{action.address}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{:else}
	<p>当てはまる操作はありません。</p>
{/if}
<Next next={data.next} />

<style>
	.failed {
		color: var(--danger);
	}
	.fields {
		min-width: 200px;
		white-space: normal;
	}
</style>
