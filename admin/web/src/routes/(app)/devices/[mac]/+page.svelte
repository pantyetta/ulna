<script lang="ts">
	import { devices } from '#lib/api/devices.ts';
	import Delete from '#lib/components/Delete.svelte';
	import Form from '#lib/components/Form.svelte';
	import Notice from '#lib/components/Notice.svelte';
	import Vlan from '#lib/components/Vlan.svelte';
	import { vlan } from '#lib/fields.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();

	async function change(form: FormData) {
		await devices.change(data.mac, vlan(form));
		return `/devices/${encodeURIComponent(data.mac)}?done=changed`;
	}

	async function remove() {
		await devices.delete(data.mac);
		return '/devices?done=deleted';
	}
</script>

<svelte:head><title>{data.mac} - ulna</title></svelte:head>

<Notice />
<div class="head">
	<h1>{data.mac}</h1>
	<a href="/connections?mac={encodeURIComponent(data.mac)}">接続の履歴</a>
</div>
{#key data}
	<Form submit={change} button="変更する"><Vlan vlan={data.vlan} /></Form>
{/key}
<Delete what={data.mac} submit={remove}>
	次の認証から通らなくなります。今つながっている接続は切れません。
</Delete>
