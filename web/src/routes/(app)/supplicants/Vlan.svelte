<script lang="ts">
	import Input from '#lib/components/Input.svelte';

	let { vlan = null }: { vlan?: number | null } = $props();
</script>

<Input
	label="VLAN"
	hint="空の場合は、スイッチやAPの設定に従います。"
	name="vlan"
	type="number"
	min="1"
	max="4094"
	value={vlan ?? ''}
/>
