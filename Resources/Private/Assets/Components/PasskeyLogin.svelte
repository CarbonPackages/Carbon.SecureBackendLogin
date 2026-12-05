<!--
    The second way in on Neos' login page: a separator and a "Sign in with a passkey" button
    below the password form, like the password's quieter, safer sibling.

    On browsers that support it, the same options also arm the form's autofill (conditional
    mediation): focusing the username field offers the saved passkeys right there.
-->
<script>
    import { onMount } from "svelte";
    import PasskeyButton from "./PasskeyButton.svelte";
    import {
        get,
        post,
        isCancelled,
        isSupported,
        signalUnknown,
    } from "../Lib/webauthn";

    let { optionsUri, uri, translate } = $props();

    let controller = null;

    function abortConditional() {
        controller?.abort();
        controller = null;
    }

    async function verify(options, credential) {
        try {
            return await post(uri, "", { credential });
        } catch (error) {
            if (error?.status === 404) {
                await signalUnknown(options.rpId, credential.id);
            }
            throw error;
        }
    }

    /** Offer saved passkeys in the username field's autofill, where supported. */
    async function armConditional() {
        if (
            !isSupported() ||
            typeof PublicKeyCredential.getClientCapabilities !== "function"
        ) {
            return;
        }
        try {
            const capabilities =
                await PublicKeyCredential.getClientCapabilities();
            if (capabilities?.conditionalGet !== true) {
                return;
            }
            const { options } = await post(optionsUri, "");
            abortConditional();
            controller = new AbortController();
            const credential = await get(
                options,
                "conditional",
                controller.signal,
            );
            const result = await verify(options, credential);
            if (result.redirect) {
                window.location.assign(result.redirect);
            } else {
                window.location.reload();
            }
        } catch (error) {
            if (!isCancelled(error)) {
                console.error("Conditional passkey sign-in failed:", error);
            }
        }
    }

    onMount(() => {
        armConditional();
        return abortConditional;
    });
</script>

<PasskeyButton
    mode="primary"
    {optionsUri}
    {uri}
    {translate}
    csrf=""
    primary={false}
    {abortConditional}
    onSettled={armConditional}
    seperator={true}
/>
