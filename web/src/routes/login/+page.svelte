<script lang="ts">
	import { page } from '$app/state';
	import { logIn } from '#lib/api/session.ts';
	import Form from '#lib/components/Form.svelte';
	import { secret, text } from '#lib/fields.ts';

	async function submit(form: FormData) {
		await logIn(text(form, 'name'), secret(form, 'password'));
		return '/';
	}
</script>

<svelte:head><title>ログイン - ulna</title></svelte:head>

<main>
	<h1>ulna 管理画面</h1>
	{#if page.url.searchParams.has('ended')}
		<p>ログインの有効期限が切れました。再度ログインしてください。</p>
	{/if}
	<Form {submit} button="ログイン">
		<label>ユーザー名<input name="name" required autocomplete="username" /></label>
		<label>
			パスワード
			<input name="password" type="password" required autocomplete="current-password" />
		</label>
	</Form>
</main>

<style>
	main {
		max-width: 360px;
		margin: 12vh auto 0;
		padding: 0 16px;
	}
	h1 {
		margin-bottom: 24px;
	}
	label {
		display: block;
		margin-bottom: 16px;
		font-weight: 700;
	}
	input {
		font-weight: 400;
	}
</style>
