<script lang="ts">
	import { page } from '$app/state';
	import { radsecClients } from '#lib/api/radsec-clients.ts';
	import DeleteItem from '#lib/components/DeleteItem.svelte';
	import Form from '#lib/components/Form.svelte';
	import Popup from '#lib/components/Popup.svelte';
	import { over } from '#lib/over.ts';
	import Fields from '../../Fields.svelte';
	import { fields } from '../../fields.ts';
	import { LIST } from '../../list.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	let removing = $state<string>();

	async function change(form: FormData) {
		await radsecClients.change(data.name, fields(form));
		return over(page.url, LIST.path, 'changed');
	}
</script>

<Popup title={data.name} kind="RadSec" list={LIST.path}>
	{#snippet more()}
		<a href="/history/connections?client={encodeURIComponent(data.name)}">接続履歴</a>
	{/snippet}
	{#snippet children(close)}
		{#key data}
			<Form submit={change} cancel={close} remove={() => (removing = data.name)} button="変更">
				<Fields client={data} />
			</Form>
		{/key}
		<DeleteItem list={LIST} bind:name={removing} />
	{/snippet}
</Popup>
