<script lang="ts">
	import Notice from '#lib/components/Notice.svelte';
	import Next from '#lib/components/Next.svelte';
	import Search from '#lib/components/Search.svelte';
	import { STORAGE, vlanText } from '#lib/messages.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
</script>

<svelte:head><title>ユーザー - ulna</title></svelte:head>

<Notice />
<div class="head">
	<h1>ユーザー</h1>
	<Search label="名前(完全一致)" />
	<a class="button main" href="/users/new">追加</a>
</div>

{#if data.items.length}
	<div class="scroll">
		<table>
			<thead><tr><th>名前</th><th>保存の形</th><th>VLAN</th></tr></thead>
			<tbody>
				{#each data.items as user (user.name)}
					<tr>
						<th scope="row">
							<a href="/users/name/{encodeURIComponent(user.name)}">{user.name}</a>
						</th>
						<td>{user.storage ? STORAGE[user.storage] : '使えない(登録し直してください)'}</td>
						<td>{vlanText(user.vlan)}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{:else}
	<p>まだユーザーがいません。「追加」から登録します。</p>
{/if}
<Next next={data.next} />
