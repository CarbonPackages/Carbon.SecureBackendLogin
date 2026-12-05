export type Translate = (id: string) => string;

export async function loadTranslations(configuration: HTMLElement): Promise<Translate> {
    const { uri, language } = configuration.dataset;
    if (!uri || !language) {
        throw new Error("Missing translation endpoint configuration.");
    }
    const url = new URL(uri, window.location.origin);
    const response = await fetch(url, {
        headers: { Accept: "application/json", "Accept-Language": language },
    });
    if (!response.ok) {
        throw new Error(`Translation request failed (${response.status}).`);
    }
    const units: unknown = await response.json();
    if (!units || typeof units !== "object") {
        throw new Error("Invalid translation catalog.");
    }
    return (id) => {
        const value: unknown = Object.getOwnPropertyDescriptor(units, id)?.value;
        if (typeof value !== "string") {
            throw new Error(`Missing translation: ${id}`);
        }
        return value;
    };
}
