<script>
    import { onDestroy } from "svelte";

    let { secret, translate } = $props();
    const id = $props.id();
    const supportsCommands =
        typeof window !== "undefined" && "CommandEvent" in window;
    let feedback = $state("");
    let copied = $state(false);
    let timer;
    let lastMessage = "";
    const labels = $derived({
        copy: translate("pair.copy"),
        copied: translate("pair.copied"),
        failed: translate("pair.copyFailed"),
    });

    async function copy() {
        try {
            await navigator.clipboard.writeText(secret);
            copied = true;
        } catch (error) {
            console.error("Could not copy the authenticator key:", error);
            copied = false;
        }
        let message = copied ? labels.copied : labels.failed;
        if (message === lastMessage) {
            message += "\u00a0";
        }
        lastMessage = message;
        feedback = message;
        clearTimeout(timer);
        timer = setTimeout(() => {
            feedback = "";
            copied = false;
        }, 3000);
    }

    onDestroy(() => clearTimeout(timer));
</script>

<span class="copy-secret" {id} oncommand={supportsCommands ? copy : undefined}>
    <button
        type="button"
        class="neos-button"
        command="--copy"
        commandfor={id}
        aria-label={labels.copy}
        onclick={supportsCommands ? undefined : copy}
    >
        <svg
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="1.7"
            aria-hidden="true"
        >
            {#if copied}
                <path d="m5 12 4 4L19 6" />
            {:else}
                <rect x="8" y="8" width="12" height="13" rx="2" />
                <path
                    d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h3"
                />
            {/if}
        </svg>
    </button>
    <span class="feedback" role="status">{feedback}</span>
</span>

<style>
    .copy-secret {
        display: inline-flex;
        position: relative;
    }

    .neos-button.neos-button {
        margin: 0;
        border-top-right-radius: 2px;
        border-bottom-right-radius: 2px;
    }

    .neos-button {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        min-inline-size: 40px;
        min-block-size: 40px;
        padding: 0;
        cursor: pointer;
    }

    svg {
        width: 18px;
        height: 18px;
    }

    .feedback {
        position: absolute;
        inset-inline-end: 0;
        inset-block-start: -0.25rem;
        translate: 0 -100%;
        z-index: 1;
        padding: 0.25rem 0.5rem;
        background: #222;
        color: #fff;
        font-size: 12px;
        width: max-content;
        max-width: 240px;
        opacity: 1;
        border-radius: 2px;
    }

    .feedback:empty {
        opacity: 0;
    }
</style>
