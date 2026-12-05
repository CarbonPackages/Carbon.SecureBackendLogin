/*
 * One script for every door of the backend:
 *
 *  - Neos' login page: a "Sign in with a passkey" button below the password form, and saved
 *    passkeys in the username field's autofill.
 *  - our own pages (the challenge after the password, the setup) and the backend modules:
 *    passkey buttons wired up, and plain one-time-code inputs upgraded to the box-per-digit
 *    input. Everything keeps working when this script never arrives: the server renders real
 *    forms, this only makes them nicer.
 */
import { mount } from "svelte";
import OtpInput from "./Components/OtpInput.svelte";
import PasskeyButton from "./Components/PasskeyButton.svelte";
import PasskeyLogin from "./Components/PasskeyLogin.svelte";
import CopySecret from "./Components/CopySecret.svelte";
import Icons from "./Presentation/Icons.svelte";
import { loadTranslations, type Translate } from "./Lib/translations";

function singleSelect(selector: string, root: Document | HTMLElement = document): HTMLElement | null {
    return root.querySelector<HTMLElement>(selector);
}

function multiSelect(selector: string, root: Document | HTMLElement = document): Array<HTMLElement> {
    return [...root.querySelectorAll<HTMLElement>(selector)];
}

/** The base of the site, taken from the login page's own address (…/neos/login). */
function secureLoginPath(suffix: string): string {
    const path = window.location.pathname;
    const marker = path.lastIndexOf("neos/login");
    const base = marker >= 0 ? path.slice(0, marker) : "/";
    return `${base}neos/secure-login/${suffix}`;
}

function renamePassKeyFormHelper(): string {
    multiSelect(".sbl-rename-passkey").forEach((form) => {
        const input = singleSelect("input[type='text']", form);
        const savedValue = input?.defaultValue ?? "";
        const button = singleSelect("button[type='submit']", form);
        let showLabel = true;
        const label = singleSelect("label", form);
        if (!input || !button || !label) {
            return;
        }
        input.addEventListener("input", () => {
            const newShowLabel = input.value === savedValue;
            if (newShowLabel === showLabel) {
                return;
            }
            showLabel = newShowLabel;
            const hideElement = showLabel ? button : label;
            const showElement = showLabel ? label : button;
            hideElement.setAttribute("hidden", "hidden");
            showElement.removeAttribute("hidden");
        });
    });
}

function addIcons() {
    const attr = "data-sbl-icon";
    multiSelect(`[${attr}]`).forEach((element) => {
        const icon = element.getAttribute(attr) ?? "passkey";
        mount(Icons, {
            target: element.parentNode,
            anchor: element,
            props: {
                class: element.className,
                icon,
            },
        });
        element.remove();
    });
}

/** Neos' login page: the passkey button below the password form. */
function enhanceLoginPage(translate: Translate): void {
    const form = singleSelect('form[name="login"]');
    const username = singleSelect("#username");
    if (!form || !username) {
        return;
    }

    username.setAttribute("autocomplete", "username");
    const target = document.createElement("div");
    target.className = "sbl-text-white";
    form.insertAdjacentElement("afterend", target);
    mount(PasskeyLogin, {
        target,
        props: {
            optionsUri: secureLoginPath("login/passkey-options"),
            uri: secureLoginPath("login/passkey"),
            translate,
        },
    });
}

/** Server-rendered passkey buttons on our own pages and in the backend modules. */
function upgradePasskeyButtons(translate: Translate): void {
    multiSelect("[data-sbl-passkey]").forEach((button) => {
        const data = button.dataset;
        const target = document.createElement("div");
        target.className = "sbl-passkey-mount";
        button.insertAdjacentElement("beforebegin", target);
        const props = {
            mode: data.sblPasskey === "register" ? "register" : "login",
            optionsUri: data.optionsUri ?? "",
            uri: data.uri ?? "",
            csrf: data.csrf ?? "",
            primary: button.classList.contains("neos-button-primary"),
            context: data.context ?? "",
            inline: data?.inline != undefined,
            translate,
        };
        button.remove();
        mount(PasskeyButton, { target, props });
    });
}

function upgradeSecretCopyButtons(translate: Translate): void {
    multiSelect("[data-sbl-copy-secret]").forEach((secret) => {
        const target = document.createElement("span");
        secret.insertAdjacentElement("afterend", target);
        mount(CopySecret, {
            target,
            props: { secret: secret.textContent?.replace(/\s/g, "") ?? "", translate },
        });
    });
}

/** Plain one-time-code inputs become the box-per-digit input, same form, same field name. */
function upgradeOtpInputs(): void {
    const mode = singleSelect("[data-sbl-passkey]")?.dataset.sblPasskey;
    multiSelect("input[data-sbl-otp]").forEach((input) => {
        const label = input.labels?.[0]?.textContent?.trim() ?? "Code";
        const target = document.createElement("div");
        const id = input.id;
        const autofocus = !["login", "register"].includes(mode);
        input.insertAdjacentElement("beforebegin", target);
        const props = {
            name: input.name,
            length: Number(input.maxLength) > 0 ? Number(input.maxLength) : 6,
            autosubmit: input.dataset.sblAutosubmit === "true",
            label,
            describedBy: input.getAttribute("aria-describedby") ?? "",
            id,
            autofocus,
        };
        input.remove();
        mount(OtpInput, { target, props });
    });
}

/** A form that removes something asks first, in words the server translated. */
function wireConfirmations(): void {
    multiSelect("form[data-confirm]").forEach((form) => {
        form.addEventListener("submit", (event) => {
            if (!window.confirm(form.dataset.confirm)) {
                event.preventDefault();
            }
        });
    });
}

function relativeTime(): void {
    multiSelect("time[datetime][data-relativetime]").forEach((element) => {
        const locale = element.dataset.locale || undefined;
        const options = element.dataset.options ? JSON.parse(element.dataset.options) : undefined;
        element.innerText = getRelativeTimeString(new Date(element.getAttribute("datetime")), locale, options);
    });
}

function getRelativeTimeString(date, locale, options) {
    const deltaSeconds = Math.round((date.getTime() - Date.now()) / 1000);

    // Array reprsenting one minute, hour, day, week, month, etc in seconds
    const cutoffs = [60, 3600, 86400, 86400 * 7, 86400 * 30, 86400 * 365, Infinity];

    // Array equivalent to the above but in the string representation of the units
    const units = ["second", "minute", "hour", "day", "week", "month", "year"];

    // Grab the ideal cutoff unit
    const unitIndex = cutoffs.findIndex((cutoff) => cutoff > Math.abs(deltaSeconds));

    // Get the divisor to divide from the seconds. E.g. if our unit is "day" our divisor
    // is one day in seconds, so we can divide our seconds by this to get the # of days
    const divisor = unitIndex ? cutoffs[unitIndex - 1] : 1;

    // Intl.RelativeTimeFormat do its magic
    const rtf = new Intl.RelativeTimeFormat(locale, options);
    return rtf.format(Math.floor(deltaSeconds / divisor), units[unitIndex]);
}

const boot = async (): Promise<void> => {
    upgradeOtpInputs();
    wireConfirmations();
    addIcons();
    renamePassKeyFormHelper();
    relativeTime();
    const configuration = singleSelect("[data-sbl-translations]");
    if (!configuration) {
        console.error("Missing secure login translation configuration.");
        return;
    }
    try {
        const translate = await loadTranslations(configuration);
        enhanceLoginPage(translate);
        upgradePasskeyButtons(translate);
        upgradeSecretCopyButtons(translate);
    } catch (error) {
        console.error("Secure login translations could not be loaded:", error);
        const message = document.createElement("p");
        message.className = "sbl-message sbl-message--error";
        message.setAttribute("role", "alert");
        message.textContent = configuration.dataset.error ?? String(error);
        const content = singleSelect(".sbl, form[name=login]");
        if (content) {
            content.append(message);
        } else {
            configuration.after(message);
        }
    }
};

if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
} else {
    boot();
}
