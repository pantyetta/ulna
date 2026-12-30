<script lang="ts">
	let { label }: { label: string } = $props();
</script>

<form method="GET" role="search">
	<label>{label}<input name="find" required /></label>
	<button>開く</button>
</form>

<style>
	form {
		display: flex;
		align-items: end;
	}
	label {
		font-size: 13px;
	}
	input {
		font-size: 15px;
		border-radius: 4px 0 0 4px;
	}
	button {
		border-color: var(--line);
		border-left: 0;
		border-radius: 0 4px 4px 0;
	}
</style>
