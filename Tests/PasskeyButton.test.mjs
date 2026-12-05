import assert from 'node:assert/strict';
import { build } from 'esbuild';
import sveltePlugin from 'esbuild-svelte';
import { fileURLToPath } from 'node:url';

const result = await build({
    absWorkingDir: fileURLToPath(new URL('..', import.meta.url)),
    stdin: {
        contents: `
            export { default as Button } from './Resources/Private/Assets/Presentation/PasskeyButton.svelte';
            export { render } from 'svelte/server';
            export { loadTranslations } from './Resources/Private/Assets/Lib/translations.ts';
        `,
        resolveDir: fileURLToPath(new URL('..', import.meta.url)),
    },
    bundle: true,
    format: 'esm',
    platform: 'node',
    outfile: 'passkey-test.js',
    write: false,
    plugins: [sveltePlugin({ compilerOptions: { generate: 'server' } })],
});
const script = result.outputFiles.find((file) => file.path.endsWith('.js'));
const { Button, render, loadTranslations } = await import(`data:text/javascript;base64,${Buffer.from(script.contents).toString('base64')}`);

const cases = [
    ['primary', '', 'passkey.signIn'],
    ['login', '', 'challenge.passkey.button'],
    ['register', '', 'setup.passkey.button'],
    ['register', 'add', 'account.passkey.add'],
];

globalThis.window = { location: { origin: 'https://example.test' } };
const configuration = { dataset: { uri: '/neos/secure-login/translations', language: 'de' } };
globalThis.fetch = async (url, options) => {
    assert.equal(url.pathname, '/neos/secure-login/translations');
    assert.equal(url.search, '');
    assert.equal(options.headers['Accept-Language'], 'de');
    const ids = [
        ...cases.map(([, , id]) => id), 'challenge.or', 'passkey.waiting', 'error.generic',
        'passkey.unsupportedPrimary', 'passkey.unsupported', 'passkey.unsupportedSetup',
    ];
    return Response.json({
        'Carbon.SecureBackendLogin:Modules': Object.fromEntries(ids.map((id) => [id, `Translated ${id}`])),
    });
};
const translate = await loadTranslations(configuration);

for (const [props, text] of [
    ...cases.map(([mode, context, id]) => [{ mode, context }, `Translated ${id}`]),
    [{ busy: true }, 'Translated passkey.waiting'],
    [{ status: 'failed' }, 'Translated error.generic'],
    [{ supported: false, mode: 'register' }, 'Translated passkey.unsupportedSetup'],
    [{ status: 'Server error' }, 'Server error'],
]) {
    const body = render(Button, { props: { translate, supported: true, ...props } }).body;
    assert.ok(body.includes(text), `expected ${text}`);
}

assert.throws(() => translate('missing'), /Missing translation/);
globalThis.fetch = async () => new Response('', { status: 503 });
await assert.rejects(loadTranslations(configuration), /503/);
globalThis.fetch = async () => Response.json({});
await assert.rejects(loadTranslations(configuration), /Invalid translation response/);
console.log('Passkey endpoint translations OK');
