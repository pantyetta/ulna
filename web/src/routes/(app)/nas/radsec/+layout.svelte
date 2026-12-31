<script lang="ts">
	import ListView from '#lib/components/ListView.svelte';
	import type { LayoutProps } from './$types';
	import { LIST } from './list.ts';

	let { data, children }: LayoutProps = $props();
</script>

<p class="quiet">TLSで暗号化して接続する機器です。共有シークレットではなく、証明書で識別します。</p>
<ListView
	list={LIST}
	{data}
	hint="名称、証明書名、またはアドレスの一部で検索できます。"
	columns={['名称', '証明書名', 'アドレス', 'MAC認証']}
	name={(client) => client.name}
>
	{#snippet cells(client)}
		<td class="mono">{client.certificate_name}</td>
		<td>{client.address ?? '制限なし'}</td>
		<td>{client.mac_authentication ? '許可' : '-'}</td>
	{/snippet}
</ListView>
{@render children()}
