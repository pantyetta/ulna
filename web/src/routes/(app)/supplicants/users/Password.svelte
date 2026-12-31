<script lang="ts">
	import { STORAGE } from '#lib/messages.ts';
	import Input from '#lib/components/Input.svelte';
	import Row from '#lib/components/Row.svelte';

	let { storage = null, isNew = false }: { storage?: string | null; isNew?: boolean } = $props();

	const chosen = $derived(storage ?? 'argon2');
</script>

<Input
	label="パスワード"
	hint={isNew ? undefined : '空の場合は変更しません。'}
	name="password"
	type="password"
	autocomplete="new-password"
	required={isNew}
/>
<Row
	label="保存形式"
	hint="Argon2が最も安全です(EAP-TTLS/PAP用)。NTハッシュは、PEAPを使用する場合だけ選択してください。平文はCHAPとEAP-MD5用で、推奨しません。"
>
	{#snippet children(ties)}
		<select {...ties} name="storage">
			{#each Object.entries(STORAGE) as [value, title] (value)}
				<option {value} selected={value === chosen}>{title}</option>
			{/each}
		</select>
	{/snippet}
</Row>
