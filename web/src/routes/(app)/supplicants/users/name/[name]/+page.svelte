<script lang="ts">
	import { page } from '$app/state';
	import { type Storage, type UserChange, users } from '#lib/api/users.ts';
	import { ApiError } from '#lib/api/request.ts';
	import DeleteItem from '#lib/components/DeleteItem.svelte';
	import Form from '#lib/components/Form.svelte';
	import Popup from '#lib/components/Popup.svelte';
	import { over } from '#lib/over.ts';
	import { secret, text, vlan } from '#lib/fields.ts';
	import Vlan from '../../../Vlan.svelte';
	import { LIST } from '../../list.ts';
	import Password from '../../Password.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	let removing = $state<string>();

	async function change(form: FormData) {
		const body: UserChange = { vlan: vlan(form) };
		const password = secret(form, 'password');
		const storage = text(form, 'storage') as Storage;
		if (password) Object.assign(body, { password, storage });
		else if (data.storage && storage !== data.storage) {
			throw new ApiError(422, 'invalid_value', '保存形式の変更には、パスワードの再入力が必要です');
		}
		await users.change(data.name, body);
		return over(page.url, LIST.path, 'changed');
	}
</script>

<Popup title={data.name} kind="ユーザー" list={LIST.path}>
	{#snippet more()}
		<a href="/history/connections?user={encodeURIComponent(data.name)}">接続履歴</a>
	{/snippet}
	{#snippet children(close)}
		{#key data}
			<Form submit={change} cancel={close} remove={() => (removing = data.name)} button="変更">
				<Password storage={data.storage} />
				<Vlan vlan={data.vlan} />
			</Form>
		{/key}
		<DeleteItem list={LIST} bind:name={removing} />
	{/snippet}
</Popup>
