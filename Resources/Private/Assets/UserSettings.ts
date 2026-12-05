declare global {
    interface Window {
        NeosCMS?: {
            I18n?: {
                translate: (id: string, fallback: string, packageKey: string, source: string) => string;
            };
        };
    }
}

function injectButton() {
    const injectPosition = document
        .querySelector<HTMLElement>(".neos-module-user-usersettings form.user-edit #interfaceLanguage")
        ?.closest("fieldset");
    const menu = document.querySelector<HTMLElement>(".neos-user-menu[data-module-basepath]");
    const base = menu?.dataset.moduleBasepath;
    if (!injectPosition || !base) {
        return;
    }
    const className = injectPosition.className;

    const fieldset = document.createElement("fieldset");
    fieldset.className = className;
    const legend = document.createElement("legend");
    legend.textContent =
        window.NeosCMS?.I18n?.translate(
            "account.settingsLegend",
            "Two-step verification",
            "Carbon.SecureBackendLogin",
            "Modules",
        ) || "Two-step verification";
    fieldset.append(legend);

    const link = document.createElement("a");
    link.style.marginTop = "1em";
    link.className = "neos-button";
    link.href = `${base.replace(/\/$/, "")}/user/secureLogin`;
    link.textContent =
        window.NeosCMS?.I18n?.translate(
            "account.settingsLink",
            "Manage passkeys and authenticator app",
            "Carbon.SecureBackendLogin",
            "Modules",
        ) || "Manage passkeys and authenticator app";
    fieldset.append(link);
    injectPosition.after(fieldset);
}

if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", injectButton);
} else {
    injectButton();
}
