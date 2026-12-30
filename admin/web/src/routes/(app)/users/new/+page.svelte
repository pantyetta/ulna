<script lang="ts">
	import { type Storage, users } from '#lib/api/users.ts';
	import Form from '#lib/components/Form.svelte';
	import Input from '#lib/components/Input.svelte';
	import Password from '#lib/components/Password.svelte';
	import Vlan from '#lib/components/Vlan.svelte';
	import { secret, text, vlan } from '#lib/fields.ts';

	async function submit(form: FormData) {
		const name = text(form, 'name');
		await users.create(name, {
			password: secret(form, 'password'),
			storage: text(form, 'storage') as Storage,
			vlan: vlan(form),
		});
		return `/users/name/${encodeURIComponent(name)}?done=created`;
	}
</script>

<svelte:head><title>ユーザーの追加 - ulna</title></svelte:head>

<div class="head"><h1>ユーザーの追加</h1></div>
<Form {submit} button="追加する">
	<Input label="名前" hint="後から変えられません。" name="name" required autocomplete="off" />
	<Password isNew />
	<Vlan />
</Form>
