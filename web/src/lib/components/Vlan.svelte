<script lang="ts">
	import Input from './Input.svelte';

	let { vlan = null }: { vlan?: number | null } = $props();
</script>

<Input
	label="VLAN"
	hint="空なら、スイッチやAPの設定に任せます。"
	name="vlan"
	type="number"
	min="1"
	max="4094"
	value={vlan ?? ''}
/>
