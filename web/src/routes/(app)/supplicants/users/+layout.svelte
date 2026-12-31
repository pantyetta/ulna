<script lang="ts">
	import ListView from '#lib/components/ListView.svelte';
	import { vlanText } from '#lib/messages.ts';
	import type { LayoutProps } from './$types';
	import { LIST } from './list.ts';

	let { data, children }: LayoutProps = $props();
</script>

<ListView
	list={LIST}
	{data}
	hint="ユーザー名の一部で検索できます。"
	columns={['ユーザー名', 'VLAN']}
	name={(user) => user.name}
>
	{#snippet cells(user)}
		<td>{vlanText(user.vlan)}</td>
	{/snippet}
</ListView>
{@render children()}
