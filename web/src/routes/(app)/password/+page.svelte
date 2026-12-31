<script lang="ts">
	import { ApiError } from '#lib/api/request.ts';
	import { changePassword } from '#lib/api/session.ts';
	import Form from '#lib/components/Form.svelte';
	import Input from '#lib/components/Input.svelte';
	import Notice from '#lib/components/Notice.svelte';
	import { secret } from '#lib/fields.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();

	async function submit(form: FormData) {
		const next = secret(form, 'new');
		if (next !== secret(form, 'again')) {
			throw new ApiError(422, 'invalid_value', '新しいパスワードが一致しません');
		}
		await changePassword(secret(form, 'current'), next);
		return '/password?done=password';
	}
</script>

<svelte:head><title>パスワード変更 - ulna</title></svelte:head>

<Notice />
<div class="head"><h1>パスワード変更</h1></div>
<p class="quiet">変更すると、ほかの場所のログインは無効になります。</p>
{#key data.administrator}
	<Form {submit} button="変更">
		<!-- Tells password managers whose password this is. -->
		<input hidden autocomplete="username" value={data.administrator.name} />
		<Input
			label="現在のパスワード"
			name="current"
			type="password"
			autocomplete="current-password"
			required
		/>
		<Input
			label="新しいパスワード"
			hint="12文字以上で指定してください。"
			name="new"
			type="password"
			autocomplete="new-password"
			minlength={12}
			required
		/>
		<Input
			label="新しいパスワード(確認)"
			name="again"
			type="password"
			autocomplete="new-password"
			required
		/>
	</Form>
{/key}
