<script lang="ts">
	import { page } from '$app/state';
</script>

<svelte:head><title>エラー - ulna</title></svelte:head>

<div class="head"><h1>表示エラー</h1></div>
<p>{page.error?.message}</p>
<p><a href="/">トップページへ</a></p>
