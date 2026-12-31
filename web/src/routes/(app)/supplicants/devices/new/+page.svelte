<script lang="ts">
	import { page } from '$app/state';
	import { devices } from '#lib/api/devices.ts';
	import Form from '#lib/components/Form.svelte';
	import Popup from '#lib/components/Popup.svelte';
	import { over } from '#lib/over.ts';
	import Input from '#lib/components/Input.svelte';
	import { text, vlan } from '#lib/fields.ts';
	import Vlan from '../../Vlan.svelte';
	import { LIST } from '../list.ts';

	async function submit(form: FormData) {
		await devices.create(text(form, 'mac'), vlan(form));
		return over(page.url, LIST.path, 'created');
	}
</script>

<Popup title="端末の追加" list={LIST.path}>
	{#snippet children(close)}
		<Form {submit} cancel={close} button="追加">
			<Input
				label="MACアドレス"
				hint="MACアドレスは偽装が容易なため、VLANで接続先を制限してください。NASの設定でMAC認証を許可する必要があります。"
				name="mac"
				class="mono"
				required
				autocomplete="off"
				placeholder="00:11:22:aa:bb:cc"
			/>
			<Vlan />
		</Form>
	{/snippet}
</Popup>
