<script lang="ts">
	import { type Storage, type UserChange, users } from '#lib/api/users.ts';
	import { ApiError } from '#lib/api/request.ts';
	import Delete from '#lib/components/Delete.svelte';
	import Form from '#lib/components/Form.svelte';
	import Notice from '#lib/components/Notice.svelte';
	import Password from '#lib/components/Password.svelte';
	import Vlan from '#lib/components/Vlan.svelte';
	import { secret, text, vlan } from '#lib/fields.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();

	async function change(form: FormData) {
		const body: UserChange = { vlan: vlan(form) };
		const password = secret(form, 'password');
		const storage = text(form, 'storage') as Storage;
		if (password) Object.assign(body, { password, storage });
		else if (data.storage && storage !== data.storage) {
			throw new ApiError(422, 'invalid_value', '保存の形を変えるには、パスワードも要ります');
		}
		await users.change(data.name, body);
		return `/users/name/${encodeURIComponent(data.name)}?done=changed`;
	}

	async function remove() {
		await users.delete(data.name);
		return '/users?done=deleted';
	}
</script>

<svelte:head><title>{data.name} - ulna</title></svelte:head>

<Notice />
<div class="head">
	<h1>{data.name}</h1>
	<a href="/connections?user={encodeURIComponent(data.name)}">接続の履歴</a>
</div>
{#key data}
	<Form submit={change} button="変更する">
		<Password storage={data.storage} />
		<Vlan vlan={data.vlan} />
	</Form>
{/key}
<Delete what={data.name} submit={remove}>
	次の認証から通らなくなります。今つながっている接続は切れません。接続の履歴は残ります。
</Delete>
