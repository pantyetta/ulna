<script lang="ts">
	import type { Client } from '#lib/api/clients.ts';
	import ClientFlags from '#lib/components/ClientFlags.svelte';
	import Input from '#lib/components/Input.svelte';
	import Secret from '#lib/components/Secret.svelte';

	/** Without one: for a new NAS. */
	let { client }: { client?: Client } = $props();

	const NEW = {
		mac_authentication: false,
		status_server: true,
		require_message_authenticator: true,
	};
</script>

{#if !client}
	<Input
		label="名前"
		hint="記録に出る名前です。後から変えられません。"
		name="name"
		required
		autocomplete="off"
	/>
{/if}
<Input
	label="アドレス"
	hint="NASのIPアドレス。192.0.2.0/24のような範囲でも書けます。"
	name="address"
	class="mono"
	required
	value={client?.address ?? ''}
	placeholder="192.0.2.10"
/>
<Secret required={!client} />
<ClientFlags flags={client ?? NEW} />
