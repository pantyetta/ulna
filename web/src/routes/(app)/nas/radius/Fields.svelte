<script lang="ts">
	import type { Client } from '#lib/api/clients.ts';
	import Input from '#lib/components/Input.svelte';
	import Flags from '../Flags.svelte';
	import Secret from './Secret.svelte';

	/** Without one: for a new NAS. */
	let { client }: { client?: Client } = $props();

	const NEW = {
		mac_authentication: false,
		status_server: true,
		require_message_authenticator: true,
	};
</script>

{#if !client}
	<Input label="名称" hint="追加後は変更できません。" name="name" required autocomplete="off" />
{/if}
<Input
	label="アドレス"
	hint="192.0.2.0/24のような範囲でも指定できます。"
	name="address"
	class="mono"
	required
	value={client?.address ?? ''}
	placeholder="192.0.2.10"
/>
<Secret required={!client} />
<Flags flags={client ?? NEW} />
