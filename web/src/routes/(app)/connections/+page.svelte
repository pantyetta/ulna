<script lang="ts">
	import { connections } from '#lib/api/connections.ts';
	import Delete from '#lib/components/Delete.svelte';
	import Notice from '#lib/components/Notice.svelte';
	import Next from '#lib/components/Next.svelte';
	import Time from '#lib/components/Time.svelte';
	import { bytes, duration } from '#lib/units.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();

	/** ulna-api deletes only by exactly one of these. */
	const whose = $derived.by(() => {
		const { user, mac } = data.filter;
		if (user && !mac) return { user };
		return mac && !user ? { mac } : null;
	});

	async function remove() {
		if (whose) await connections.delete(whose);
		return '/connections?done=deleted';
	}
</script>

<svelte:head><title>接続 - ulna</title></svelte:head>

<Notice />
<div class="head"><h1>接続</h1></div>
<form class="filter" method="GET">
	<label>ユーザー<input name="user" value={data.filter.user ?? ''} /></label>
	<label>MACアドレス<input name="mac" value={data.filter.mac ?? ''} /></label>
	<label>NAS<input name="client" value={data.filter.client ?? ''} /></label>
	<label>
		状態
		<select name="active">
			<option value="">すべて</option>
			<option value="true" selected={data.filter.active === true}>接続中</option>
			<option value="false" selected={data.filter.active === false}>終わった</option>
		</select>
	</label>
	<button class="main">絞る</button>
</form>

{#if data.items.length}
	<div class="scroll">
		<table>
			<thead>
				<tr>
					<th>ユーザー</th><th>端末</th><th>IPアドレス</th><th>NAS</th><th>開始</th><th>状態</th>
					<th class="number">長さ</th><th class="number">送信</th><th class="number">受信</th>
				</tr>
			</thead>
			<tbody>
				{#each data.items as connection (connection.id)}
					<tr>
						<th scope="row">{connection.user_name ?? '-'}</th>
						<td class="mono">{connection.calling_station ?? '-'}</td>
						<td class="mono">{connection.framed_ip ?? '-'}</td>
						<td>{connection.client}</td>
						<td><Time at={connection.started_at} /></td>
						<td>
							{#if connection.stopped_at}
								終了({connection.terminate_cause ?? '理由なし'})
							{:else}
								接続中(<Time at={connection.updated_at} />に報告)
							{/if}
						</td>
						<td class="number">{duration(connection.duration_seconds)}</td>
						<td class="number">{bytes(connection.input_octets)}</td>
						<td class="number">{bytes(connection.output_octets)}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{:else}
	<p>当てはまる接続はありません。NASがアカウンティングを送り、ulnaが受けているときだけ残ります。</p>
{/if}
<Next next={data.next} />
{#if whose}
	<Delete what="{Object.values(whose)[0]}の接続の履歴" submit={remove}>
		すべて消え、元に戻せません。つながっている接続は、次の報告でまた現れます。
	</Delete>
{/if}
