<script lang="ts">
	import { page } from '$app/state';
	import { devices } from '#lib/api/devices.ts';
	import DeleteItem from '#lib/components/DeleteItem.svelte';
	import Form from '#lib/components/Form.svelte';
	import Popup from '#lib/components/Popup.svelte';
	import { over } from '#lib/over.ts';
	import { vlan } from '#lib/fields.ts';
	import Vlan from '../../Vlan.svelte';
	import { LIST } from '../list.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	let removing = $state<string>();

	async function change(form: FormData) {
		await devices.change(data.mac, vlan(form));
		return over(page.url, LIST.path, 'changed');
	}
</script>

<Popup title={data.mac} kind="端末" list={LIST.path}>
	{#snippet more()}
		<a href="/history/connections?mac={encodeURIComponent(data.mac)}">接続履歴</a>
	{/snippet}
	{#snippet children(close)}
		{#key data}
			<Form submit={change} cancel={close} remove={() => (removing = data.mac)} button="変更">
				<Vlan vlan={data.vlan} />
			</Form>
		{/key}
		<DeleteItem list={LIST} bind:name={removing} />
	{/snippet}
</Popup>
