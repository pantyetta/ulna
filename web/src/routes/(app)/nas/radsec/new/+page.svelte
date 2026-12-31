<script lang="ts">
	import { page } from '$app/state';
	import { radsecClients } from '#lib/api/radsec-clients.ts';
	import Form from '#lib/components/Form.svelte';
	import Popup from '#lib/components/Popup.svelte';
	import { over } from '#lib/over.ts';
	import { text } from '#lib/fields.ts';
	import Fields from '../Fields.svelte';
	import { fields } from '../fields.ts';
	import { LIST } from '../list.ts';

	async function submit(form: FormData) {
		const name = text(form, 'name');
		await radsecClients.create(name, fields(form));
		return over(page.url, LIST.path, 'created');
	}
</script>

<Popup title="NAS(RadSec)の追加" list={LIST.path}>
	{#snippet children(close)}
		<Form {submit} cancel={close} button="追加"><Fields /></Form>
	{/snippet}
</Popup>
