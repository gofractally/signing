// PsiDE's Rust test host supplies the freshly built production modules here.
// Check deployment boundaries on those bytes, independently of the test reactors.
const host = globalThis as typeof globalThis & {
    __psideArtifacts?: Record<string, Uint8Array<ArrayBuffer>>;
    __psideFilter?: [string, string][];
    __psideDiscover?: boolean;
    __psideTests?: unknown;
};
const suite = "Release modules";
const checks: { name: string; error: string; ms: number }[] = [];
let assertions = 0;
const begin = performance.now();

function check(ok: boolean, message: string) {
    assertions++;
    if (!ok) throw Error(message);
}
for (const file of ["signhash", "signhash-query"]) {
    const name = file === "signhash"
        ? "Service exposes the chain ABI and can maintain the pending queue"
        : "Query can scan the queue and has no database write imports";
    if (host.__psideFilter && !host.__psideFilter.some(([s, t]) => s === suite && t === name)) continue;
    const start = performance.now();
    let error = "";
    if (!host.__psideDiscover) {
        try {
            const bytes = host.__psideArtifacts?.["server/" + file + ".wasm"];
            if (!bytes) throw Error("Missing production module " + file);
            const module = await WebAssembly.compile(bytes);
            const entries = WebAssembly.Module.exports(module);
            for (const fn of ["called", "start", "psibase_alloc"])
                check(entries.some(e => e.name === fn && e.kind === "function"), "Missing " + fn);
            check(!entries.some(e => e.name.startsWith("pside_test:")), "Test code in production");
            const imports = WebAssembly.Module.imports(module);
            check(imports.every(i => i.module === "env"), "Unexpected host module");
            const methods = new Set(imports.map(i => i.name));
            if (file === "signhash") {
                check(methods.has("kvPut") && methods.has("kvRemove"), "Queue operations unavailable");
            } else {
                check(methods.has("kvScan"), "No indexed queue scan");
                check(!methods.has("kvPut") && !methods.has("kvRemove"), "Query can change the queue");
            }
        } catch (e) { error = String(e); }
    }
    checks.push({ name, error, ms: performance.now() - start });
}
const failed = checks.filter(c => c.error).length;
host.__psideTests = {
    status: failed ? "failed" : "passed",
    suites: checks.length ? [{name: suite, checks, ms: performance.now() - begin}] : [],
    passed: host.__psideDiscover ? 0 : checks.length - failed,
    failed, assertions, ms: performance.now() - begin
};
export {};
