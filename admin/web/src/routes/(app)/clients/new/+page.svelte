<script lang="ts">
	import { clients } from '#lib/api/clients.ts';
	import Form from '#lib/components/Form.svelte';
	import { text } from '#lib/fields.ts';
	import Fields from '../Fields.svelte';
	import { fields } from '../fields.ts';

	async function submit(form: FormData) {
		const name = text(form, 'name');
		await clients.create(name, fields(form));
		return `/clients/name/${encodeURIComponent(name)}?done=created`;
	}
</script>

<svelte:head><title>NAS(RADIUS)の追加 - ulna</title></svelte:head>

<div class="head"><h1>NAS(RADIUS)の追加</h1></div>
<Form {submit} button="追加する"><Fields /></Form>
