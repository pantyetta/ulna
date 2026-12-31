<script lang="ts">
	import type { RadSecClient } from '#lib/api/radsec-clients.ts';
	import Input from '#lib/components/Input.svelte';
	import Flags from '../Flags.svelte';

	/** Without one: for a new NAS. */
	let { client }: { client?: RadSecClient } = $props();

	const NEW = { mac_authentication: false, status_server: true };
</script>

{#if !client}
	<Input label="名称" hint="追加後は変更できません。" name="name" required autocomplete="off" />
{/if}
<Input
	label="証明書名"
	hint="NASの証明書に含まれるDNS名です。*.ap.example.comのような形式でも指定できます。"
	name="certificate_name"
	class="mono"
	required
	value={client?.certificate_name ?? ''}
	placeholder="ap-1.example.com"
/>
<Input
	label="アドレス"
	hint="接続元を制限する場合に指定します。空の場合は制限しません。"
	name="address"
	class="mono"
	value={client?.address ?? ''}
	placeholder="192.0.2.0/24"
/>
<Flags flags={client ?? NEW} />
