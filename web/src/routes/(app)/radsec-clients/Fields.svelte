<script lang="ts">
	import type { RadSecClient } from '#lib/api/radsec-clients.ts';
	import ClientFlags from '#lib/components/ClientFlags.svelte';
	import Input from '#lib/components/Input.svelte';

	/** Without one: for a new NAS. */
	let { client }: { client?: RadSecClient } = $props();

	const NEW = { mac_authentication: false, status_server: true };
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
	label="証明書の名前"
	hint="NASの証明書に入っているDNS名。*.ap.example.comのようにも書けます。"
	name="certificate_name"
	class="mono"
	required
	value={client?.certificate_name ?? ''}
	placeholder="ap-1.example.com"
/>
<Input
	label="アドレス"
	hint="つないでくる場所も限るとき。空なら、どこからでも受けます。"
	name="address"
	class="mono"
	value={client?.address ?? ''}
	placeholder="192.0.2.0/24"
/>
<ClientFlags flags={client ?? NEW} />
