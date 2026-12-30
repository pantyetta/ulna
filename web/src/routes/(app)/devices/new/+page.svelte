<script lang="ts">
	import { devices } from '#lib/api/devices.ts';
	import Form from '#lib/components/Form.svelte';
	import Input from '#lib/components/Input.svelte';
	import Vlan from '#lib/components/Vlan.svelte';
	import { text, vlan } from '#lib/fields.ts';

	async function submit(form: FormData) {
		const { mac } = await devices.create(text(form, 'mac'), vlan(form));
		return `/devices/${encodeURIComponent(mac)}?done=created`;
	}
</script>

<svelte:head><title>端末の追加 - ulna</title></svelte:head>

<div class="head"><h1>端末の追加</h1></div>
<Form {submit} button="追加する">
	<Input
		label="MACアドレス"
		hint="簡単にまねできるので、VLANで行ける先を絞ります。NASの設定で、MAC認証を許す必要もあります。"
		name="mac"
		class="mono"
		required
		autocomplete="off"
		placeholder="00:11:22:aa:bb:cc"
	/>
	<Vlan />
</Form>
