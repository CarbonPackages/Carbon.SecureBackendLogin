<script>
    import Icon from "./Icons.svelte";
    let {
        supported,
        primary,
        busy,
        onclick,
        status,
        mode = "login",
        context = "",
        translate,
        inline = false,
        seperator = false,
    } = $props();

    const labels = $derived({
        seperator: translate("challenge.or"),
        idle: translate(
            context === "add"
                ? "account.passkey.add"
                : {
                      primary: "passkey.signIn",
                      login: "challenge.passkey.button",
                      register: "setup.passkey.button",
                  }[mode],
        ),
        unsupported: translate(
            {
                primary: "passkey.unsupportedPrimary",
                login: "passkey.unsupported",
                register: "passkey.unsupportedSetup",
            }[mode],
        ),
        waiting: translate("passkey.waiting"),
        failed: translate("error.generic"),
    });
</script>

{#if seperator}
    <div class="seperator" aria-hidden="true">
        <span>{labels.seperator}</span>
    </div>
{/if}
{#if supported}
    <button
        type="button"
        class={[
            "button neos-button",
            primary && "neos-button-primary",
            inline && "inline",
        ]}
        disabled={busy}
        {onclick}
    >
        <Icon icon="passkey" class="icon" />
        {busy ? labels.waiting : labels.idle}
    </button>
    {#if status && status !== "idle" && status !== "waiting"}
        <p class="status" role="status" aria-live="polite">
            {status === "failed" ? labels.failed : status}
        </p>
    {/if}
{:else}
    <p class="status" role="status">{labels.unsupported}</p>
{/if}

<style>
    :global(.sbl-text-white) {
        color: #fff;
    }

    .seperator {
        display: flex;
        align-items: center;
        gap: 0.75rem;
        margin: 0.75rem 0;
        color: rgba(255, 255, 255, 0.55);
        font-size: 12px;
        text-transform: uppercase;
        letter-spacing: 0.08em;

        &::before,
        &::after {
            content: "";
            flex: 1;
            height: 1px;
            background: rgba(255, 255, 255, 0.25);
        }
    }
    .button {
        width: 100%;
        display: flex;
        align-items: center;
        justify-content: center;
        gap: 0.5rem;
        height: 40px;
        padding: 0 1rem;
        border: 0;
        border-radius: 0;
        background: rgba(50, 50, 50, 0.85);
        color: #fff;
        font-size: 14px;
        cursor: pointer;
        text-shadow: none;
        box-shadow: none;

        & :global(svg.icon) {
            width: 1.1rem;
            height: 1.1rem;
            flex: none;
            margin: 0;
        }

        &:hover,
        &:focus {
            background: #3f3f3f;
        }

        &[disabled] {
            opacity: 0.6;
            cursor: progress;
        }

        &.neos-button-primary {
            background: #00adee;

            &:hover,
            &:focus {
                background: #0094cc;
            }
        }
    }

    .button.inline {
        width: auto;
        display: inline-flex;
    }

    .status {
        margin-top: 0.5rem;
        font-size: 0.85rem;
        opacity: 0.8;
        min-height: 1em;
        text-align: center;
    }
</style>
