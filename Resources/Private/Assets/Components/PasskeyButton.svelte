<!--
    One passkey button with its own status line: fetches options, runs the ceremony, posts the
    answer, and follows the redirect the server names.

    mode "login"    — second factor: answer a challenge with one of the account's own keys
    mode "register" — pair a new passkey with the signed-in account
    mode "primary"  — sign in from the login page with a discoverable credential
-->
<script>
    import {
        create,
        get,
        post,
        isSupported,
        isCancelled,
        deviceName,
        signalUnknown,
    } from "../Lib/webauthn";
    import PasskeyButton from "../Presentation/PasskeyButton.svelte";

    let {
        mode = "login",
        optionsUri,
        uri,
        csrf,
        primary = true,
        abortConditional = null,
        onSettled = null,
        seperator = false,
        context = "",
        translate,
        inline = false,
    } = $props();

    let busy = $state(false);
    let status = $state("");
    const supported = isSupported();

    async function start() {
        if (!supported || busy) {
            return;
        }
        busy = true;
        status = "waiting";
        abortConditional?.();
        try {
            const { options } = await post(optionsUri, csrf);
            let result;
            if (mode === "register") {
                const credential = await create(options);
                result = await postVerify(options, credential, {
                    name: deviceName(),
                });
            } else {
                const credential = await get(options);
                result = await postVerify(options, credential);
            }
            status = "";
            if (result.redirect) {
                window.location.assign(result.redirect);
            } else {
                window.location.reload();
            }
            return;
        } catch (error) {
            status = isCancelled(error) ? "" : error?.message || "failed";
            if (error?.redirect) {
                window.setTimeout(
                    () => window.location.assign(error.redirect),
                    1500,
                );
                return;
            }
        }
        busy = false;
        onSettled?.();
    }

    async function postVerify(options, credential, extra = {}) {
        try {
            return await post(uri, csrf, { credential, ...extra });
        } catch (error) {
            // the server does not know this credential: let the password manager drop it
            if (
                error?.status === 404 ||
                (mode === "register" && error?.status)
            ) {
                await signalUnknown(
                    options.rpId ?? options.rp?.id,
                    credential.id,
                );
            }
            throw error;
        }
    }
</script>

<PasskeyButton
    {supported}
    {primary}
    {busy}
    {status}
    {mode}
    {context}
    {translate}
    onclick={start}
    {seperator}
    {inline}
/>
