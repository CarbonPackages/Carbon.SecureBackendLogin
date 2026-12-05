/*
 * Passkeys in the browser: fetching options, running the WebAuthn ceremonies and sending the
 * result back, JSON in both directions.
 *
 * The server speaks Base64URL strings (lbuchs/webauthn with url encoding switched on), which is
 * exactly the wire format of `PublicKeyCredential.parseCreationOptionsFromJSON()`,
 * `parseRequestOptionsFromJSON()` and `credential.toJSON()`. The polyfill makes those available
 * wherever `PublicKeyCredential` itself is.
 */
import "webauthn-polyfills";

export type PasskeyLabels = {
    waiting: string;
    unsupported: string;
    failed: string;
};

export class PasskeyError extends Error {
    redirect?: string;
    status?: number;
}

export const isSupported = (): boolean =>
    typeof window.PublicKeyCredential === "function" && typeof navigator.credentials?.create === "function";

/** Closing the system dialog or timing out is not a failure worth an error message. */
export const isCancelled = (error: unknown): boolean =>
    error instanceof DOMException && ["NotAllowedError", "AbortError"].includes(error.name);

export const post = async (url: string, csrf: string, body: Record<string, unknown> = {}): Promise<any> => {
    const response = await fetch(url, {
        method: "POST",
        credentials: "same-origin",
        headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
            "X-Flow-Csrftoken": csrf,
        },
        body: JSON.stringify(body),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
        const error = new PasskeyError(data.error || response.statusText);
        error.redirect = data.redirect || data.location;
        error.status = response.status;
        throw error;
    }
    return data;
};

export const create = async (options: Record<string, unknown>): Promise<Record<string, unknown>> => {
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options as any);
    const credential = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential;
    return credential.toJSON() as unknown as Record<string, unknown>;
};

export const get = async (
    options: Record<string, unknown>,
    mediation?: CredentialMediationRequirement,
    signal?: AbortSignal,
): Promise<Record<string, unknown>> => {
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options as any);
    const credential = (await navigator.credentials.get({
        publicKey,
        ...(mediation ? { mediation } : {}),
        ...(signal ? { signal } : {}),
    })) as PublicKeyCredential;
    return credential.toJSON() as unknown as Record<string, unknown>;
};

/**
 * Tell the password manager a credential it offered is not known to the server (deleted or
 * never completed), so it can stop offering it. A progressive optimisation; gated on support.
 */
export const signalUnknown = async (rpId: unknown, credentialId: unknown): Promise<void> => {
    const signalApi = (PublicKeyCredential as any).signalUnknownCredential;
    if (typeof signalApi !== "function" || typeof rpId !== "string" || typeof credentialId !== "string") {
        return;
    }
    try {
        await signalApi.call(PublicKeyCredential, { rpId, credentialId });
    } catch {
        // never let the sync spoil the sign-in
    }
};

/** A name the person will recognise in the list later; they can have several devices. */
export const deviceName = (): string => {
    const ua = navigator.userAgent;
    for (const [needle, name] of [
        ["iPhone", "iPhone"],
        ["iPad", "iPad"],
        ["Android", "Android"],
        ["Mac", "Mac"],
        ["Windows", "Windows"],
        ["Linux", "Linux"],
    ] as const) {
        if (ua.includes(needle)) {
            return name;
        }
    }
    return "";
};
