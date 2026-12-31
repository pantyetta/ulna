<script lang="ts">
	import ListView from '#lib/components/ListView.svelte';
	import { vlanText } from '#lib/messages.ts';
	import type { LayoutProps } from './$types';
	import { LIST } from './list.ts';

	let { data, children }: LayoutProps = $props();
</script>

<p class="quiet">プリンターなど、パスワードを入力できない端末を、MACアドレスだけで認証します。</p>
<ListView
	list={LIST}
	{data}
	hint="MACアドレスの一部で検索できます。区切り記号の有無や種類は問いません。"
	columns={['MACアドレス', 'VLAN']}
	name={(device) => device.mac}
	mono
>
	{#snippet cells(device)}
		<td>{vlanText(device.vlan)}</td>
	{/snippet}
</ListView>
{@render children()}
