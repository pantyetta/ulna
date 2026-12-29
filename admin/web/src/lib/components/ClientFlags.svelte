<script lang="ts">
	interface Flags {
		mac_authentication: boolean;
		status_server: boolean;
		require_message_authenticator?: boolean;
	}
	let { flags }: { flags: Flags } = $props();

	const id = $props.id();
</script>

<div class="row" role="group" aria-labelledby={id}>
	<span {id}>動き</span>
	<div>
		<label>
			<input
				type="checkbox"
				name="mac_authentication"
				checked={flags.mac_authentication}
			/>MAC認証を許す
		</label>
		<small>登録した端末を、パスワードなしで通します。</small>
		<label>
			<input
				type="checkbox"
				name="status_server"
				checked={flags.status_server}
			/>死活確認(Status-Server)に答える
		</label>
		{#if flags.require_message_authenticator !== undefined}
			<label>
				<input
					type="checkbox"
					name="require_message_authenticator"
					checked={flags.require_message_authenticator}
				/>Message-Authenticatorを必須にする
			</label>
			<small>外すのは、対応していない古い機器だけにします。</small>
		{/if}
	</div>
</div>

<style>
	label {
		display: block;
	}
	small {
		margin: 0 0 8px 26px;
	}
</style>
