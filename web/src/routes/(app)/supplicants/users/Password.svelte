<script lang="ts">
	import Input from '#lib/components/Input.svelte';

	let { optional = false }: { optional?: boolean } = $props();
</script>

<Input
	label="パスワード"
	hint={optional ? '空の場合は変更しません。' : undefined}
	name="password"
	type="password"
	autocomplete="new-password"
	required={!optional}
/>
