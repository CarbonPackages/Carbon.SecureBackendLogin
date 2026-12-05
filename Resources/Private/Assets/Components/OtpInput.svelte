<!--
    A one-time-code input in the style of Flux UI's OTP input: one box per digit, typing hops
    forward, backspace hops back, and pasting a whole code fills every box at once.

    The real value lives in one hidden input, so the surrounding <form> posts a single `code`
    field exactly as if it were a plain text input. The first box carries
    autocomplete="one-time-code"; when iOS or a password manager drops the whole code into it,
    the digits are spread over the boxes.
-->
<script>
    import { untrack } from "svelte";

    let {
        name,
        length = 6,
        autosubmit = false,
        label = "",
        describedBy = "",
        autofocus = false,
        id = "",
    } = $props();

    let digits = $state(untrack(() => Array.from({ length }, () => "")));
    let inputs = [];
    let hidden = $state(null);
    let submitted = false;

    const value = $derived(digits.join(""));
    const complete = $derived(digits.every((digit) => digit !== ""));

    $effect(() => {
        if (autosubmit && complete && !submitted && hidden) {
            const form = hidden.closest("form");
            if (form) {
                submitted = true;
                // requestSubmit, not submit: submit listeners and validation must still run
                form.requestSubmit();
            }
        }
        if (!complete) {
            submitted = false;
        }
    });

    $effect(() => {
        if (autofocus) {
            focusBox(0);
        }
    });

    function fill(start, text) {
        const cleaned = text.replace(/\D/g, "");
        if (!cleaned) {
            return start;
        }
        // a whole code always starts at the first box, wherever it was pasted
        const from = cleaned.length >= length ? 0 : start;
        const incoming = cleaned.slice(0, length - from);
        for (let offset = 0; offset < incoming.length; offset++) {
            digits[from + offset] = incoming[offset];
        }
        return Math.min(from + incoming.length, length - 1);
    }

    function focusBox(index) {
        const input = inputs[Math.max(0, Math.min(index, length - 1))];
        input?.focus();
        input?.select();
    }

    function onInput(index, event) {
        const typed = event.currentTarget.value;
        const cleaned = typed.replace(/\D/g, "");
        if (!cleaned) {
            digits[index] = "";
            event.currentTarget.value = "";
            return;
        }
        const last = fill(index, cleaned);
        event.currentTarget.value = digits[index];
        focusBox(cleaned.length > 1 ? last : index + 1);
    }

    function onKeydown(index, event) {
        if (event.metaKey || event.ctrlKey || event.altKey) {
            return;
        }
        switch (event.key) {
            case "Backspace":
                event.preventDefault();
                if (digits[index] !== "") {
                    digits[index] = "";
                } else if (index > 0) {
                    digits[index - 1] = "";
                    focusBox(index - 1);
                }
                return;
            case "Delete":
                event.preventDefault();
                digits[index] = "";
                return;
            case "ArrowLeft":
                event.preventDefault();
                focusBox(index - 1);
                return;
            case "ArrowRight":
                event.preventDefault();
                focusBox(index + 1);
                return;
            case "Home":
                event.preventDefault();
                focusBox(0);
                return;
            case "End":
                event.preventDefault();
                focusBox(length - 1);
                return;
        }
        if (event.key.length === 1 && !/\d/.test(event.key)) {
            event.preventDefault();
        }
    }

    function onPaste(index, event) {
        event.preventDefault();
        const text = event.clipboardData?.getData("text") ?? "";
        focusBox(fill(index, text));
    }
</script>

<div class="sbl-otp" role="group" aria-label={label || undefined}>
    {#each digits as digit, index}
        <input
            bind:this={inputs[index]}
            id={index ? `${id}-${index}` : `${id}`}
            type="text"
            class="box"
            inputmode="numeric"
            maxlength={index === 0 ? length : 1}
            autocomplete={index === 0 ? "one-time-code" : "off"}
            aria-label={`${label || name} ${index + 1}/${length}`}
            aria-describedby={describedBy || undefined}
            value={digit}
            oninput={(event) => onInput(index, event)}
            onkeydown={(event) => onKeydown(index, event)}
            onpaste={(event) => onPaste(index, event)}
            onfocus={(event) => event.currentTarget.select()}
        />
    {/each}
    <input bind:this={hidden} type="hidden" {name} {value} />
</div>

<style>
    .sbl-otp {
        display: flex;
        gap: 0.5rem;
        margin: 0.25rem 0 0.75rem;
    }

    .box.box.box {
        width: 40px;
        height: 40px;
        min-width: 40px;
        padding: 0;
        border-radius: 4px;
        font-size: 1.35rem;
        font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
        text-align: center;
        caret-color: #00adee;
    }

    .box {
        border: 1px solid rgba(255, 255, 255, 0.35);
        background: rgba(0, 0, 0, 0.25);
        color: #fff;
        transition:
            border-color 0.15s ease,
            box-shadow 0.15s ease;

        &:focus {
            outline: none;
            border-color: #00adee;
            box-shadow: 0 0 0 2px rgba(0, 173, 238, 0.35);
        }
    }
</style>
