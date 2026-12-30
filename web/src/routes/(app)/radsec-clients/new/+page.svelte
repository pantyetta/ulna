<script lang="ts">
	import { radsecClients } from '#lib/api/radsec-clients.ts';
	import Form from '#lib/components/Form.svelte';
	import { text } from '#lib/fields.ts';
	import Fields from '../Fields.svelte';
	import { fields } from '../fields.ts';

	async function submit(form: FormData) {
		const name = text(form, 'name');
		await radsecClients.create(name, fields(form));
		return `/radsec-clients/name/${encodeURIComponent(name)}?done=created`;
	}
</script>

<svelte:head><title>NAS(RadSec)の追加 - ulna</title></svelte:head>

<div class="head"><h1>NAS(RadSec)の追加</h1></div>
<Form {submit} button="追加する"><Fields /></Form>
