<script lang="ts">
	import ListView from '#lib/components/ListView.svelte';
	import { STORAGE, vlanText } from '#lib/messages.ts';
	import type { LayoutProps } from './$types';
	import { LIST } from './list.ts';

	let { data, children }: LayoutProps = $props();
</script>

<ListView
	list={LIST}
	{data}
	hint="ユーザー名の一部で検索できます。"
	columns={['ユーザー名', '保存形式', 'VLAN']}
	name={(user) => user.name}
>
	{#snippet cells(user)}
		<td>{user.storage ? STORAGE[user.storage] : '使用不可(要再登録)'}</td>
		<td>{vlanText(user.vlan)}</td>
	{/snippet}
</ListView>
{@render children()}
