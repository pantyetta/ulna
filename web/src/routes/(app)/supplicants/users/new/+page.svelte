<script lang="ts">
	import { page } from '$app/state';
	import { type Storage, users } from '#lib/api/users.ts';
	import Form from '#lib/components/Form.svelte';
	import Popup from '#lib/components/Popup.svelte';
	import { over } from '#lib/over.ts';
	import Input from '#lib/components/Input.svelte';
	import { secret, text, vlan } from '#lib/fields.ts';
	import Vlan from '../../Vlan.svelte';
	import { LIST } from '../list.ts';
	import Password from '../Password.svelte';

	async function submit(form: FormData) {
		const name = text(form, 'name');
		await users.create(name, {
			password: secret(form, 'password'),
			storage: text(form, 'storage') as Storage,
			vlan: vlan(form),
		});
		return over(page.url, LIST.path, 'created');
	}
</script>

<Popup title="ユーザーの追加" list={LIST.path}>
	{#snippet children(close)}
		<Form {submit} cancel={close} button="追加">
			<Input
				label="ユーザー名"
				hint="追加後は変更できません。"
				name="name"
				required
				autocomplete="off"
			/>
			<Password isNew />
			<Vlan />
		</Form>
	{/snippet}
</Popup>
