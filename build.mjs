import esbuild from "esbuild";
import sveltePlugin from "esbuild-svelte";
import preprocess from "svelte-preprocess";

const watch = process.argv.includes("--watch");
const dev = process.argv.includes("--dev");
const minify = !dev && !watch;
const entryFiles = ["Main", "UserSettings"].map(file => `Resources/Private/Assets/${file}.ts`);

/** @type {import("esbuild").BuildOptions} */
const defaultOptions = {
    logLevel: "info",
    bundle: true,
    minify,
    sourcemap: dev,
    target: "es2020",
    legalComments: "none",
    format: "iife",
    outExtension: { ".css": ".svelte.css" },
    mainFields: ["svelte", "browser", "module", "main"],
    conditions: ["svelte", "browser", "default", "import", "module"],
    plugins: [
        sveltePlugin({
            preprocess: preprocess(),
            dev,
            compilerOptions: { css: "external" },
        }),
    ],
};

if (minify) {
    defaultOptions.drop = ["debugger"];
    defaultOptions.pure = ["console.log"];
    defaultOptions.dropLabels = ["DEV"];
}

const options = [
    {
        ...defaultOptions,
        entryPoints: entryFiles,
        outdir: "Resources/Public",
    },
];

if (watch) {
    options.forEach((opt) => esbuild.context(opt).then((ctx) => ctx.watch()));
} else {
    options.forEach((opt) => esbuild.build(opt));
}
