<script lang="ts">
	import Hint from '#lib/components/Hint.svelte';

	interface Flags {
		mac_authentication: boolean;
		status_server: boolean;
		require_message_authenticator?: boolean;
	}
	let { flags }: { flags: Flags } = $props();

	const id = $props.id();
</script>

<div class="row" role="group" aria-labelledby={id}>
	<span {id}>動作設定</span>
	<div>
		<div>
			<label>
				<input
					type="checkbox"
					name="mac_authentication"
					checked={flags.mac_authentication}
				/>MAC認証の許可
			</label>
		</div>
		<div>
			<label>
				<input
					type="checkbox"
					name="status_server"
					checked={flags.status_server}
				/>死活確認(Status-Server)への応答
			</label>
		</div>
		{#if flags.require_message_authenticator !== undefined}
			<div>
				<label>
					<input
						type="checkbox"
						name="require_message_authenticator"
						checked={flags.require_message_authenticator}
						aria-describedby="{id}-authenticator"
					/>Message-Authenticatorの必須化
				</label>
				<Hint
					id="{id}-authenticator"
					text="対応していない古い機器の場合だけ、無効にしてください。"
				/>
			</div>
		{/if}
	</div>
</div>
