<script lang="ts">
	import { clients } from '#lib/api/clients.ts';
	import Delete from '#lib/components/Delete.svelte';
	import Form from '#lib/components/Form.svelte';
	import Notice from '#lib/components/Notice.svelte';
	import Fields from '../../Fields.svelte';
	import { fields } from '../../fields.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();

	async function change(form: FormData) {
		await clients.change(data.name, fields(form));
		return `/clients/name/${encodeURIComponent(data.name)}?done=changed`;
	}

	async function remove() {
		await clients.delete(data.name);
		return '/clients?done=deleted';
	}
</script>

<svelte:head><title>{data.name} - ulna</title></svelte:head>

<Notice />
<div class="head">
	<h1>{data.name}</h1>
	<a href="/connections?client={encodeURIComponent(data.name)}">接続の履歴</a>
</div>
{#key data}
	<Form submit={change} button="変更する"><Fields client={data} /></Form>
{/key}
<Delete what={data.name} submit={remove}>このNASからの認証が、すべて通らなくなります。</Delete>
