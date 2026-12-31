<script lang="ts">
	import ListView from '#lib/components/ListView.svelte';
	import type { LayoutProps } from './$types';
	import { LIST } from './list.ts';

	let { data, children }: LayoutProps = $props();
</script>

<p class="quiet">
	認証を要求する機器(スイッチ、Wi-FiのAP、VPN)です。IPアドレスと共有シークレットで識別します。
</p>
<ListView
	list={LIST}
	{data}
	hint="名称またはアドレスの一部で検索できます。"
	columns={['名称', 'アドレス', 'MAC認証']}
	name={(client) => client.name}
>
	{#snippet cells(client)}
		<td class="mono">{client.address}</td>
		<td>{client.mac_authentication ? '許可' : '-'}</td>
	{/snippet}
</ListView>
{@render children()}
