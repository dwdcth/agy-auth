// Mock platform and spawn so every launcher branch can be checked on any host.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const source = fs.readFileSync(path.join(__dirname, '../npm/bin/agy-auth'), 'utf8');
const rootPackage = require('../package.json');

// Sentinel thrown by the mocked process.exit: the real exit never returns,
// and the launcher must behave as if it doesn't either.
const LAUNCHER_EXIT = Symbol('launcher-exit');

// Run the launcher source in a sandbox with mocked platform / arch / process /
// spawn. Returns what the launcher did: which binary it spawned, the child and
// process listeners it registered, and every process.exit code it requested.
function runLauncher(platform, arch, layout) {
    const packageName = `@ccvibe/agy-auth-${platform}-${arch}`;
    const binary = platform === 'win32' ? 'agy-auth.exe' : 'agy-auth';
    const binDir = path.resolve('/mock/node_modules/agy-auth/npm/bin');
    const expected = layout === 'flat'
        ? path.join(binDir, '../../..', packageName, binary)
        : path.join(binDir, '../..', 'node_modules', packageName, binary);

    const state = {
        spawned: false,
        exitCodes: [],
        killedWith: [],
        childListeners: new Map(),
        processListeners: new Map(),
    };
    // Deliver an event the launcher registered, absorbing the mock exit so
    // follow-up code (and this test) keeps running.
    const deliver = (listeners, event, ...args) => {
        try {
            listeners.get(event)(...args);
        } catch (e) {
            if (e !== LAUNCHER_EXIT) throw e;
        }
    };
    state.emitChild = (event, ...args) => deliver(state.childListeners, event, ...args);
    state.emitProcess = (event) => deliver(state.processListeners, event);

    vm.runInNewContext(source, {
        __dirname: binDir,
        console,
        process: {
            platform, arch, argv: ['node', 'agy-auth', '--version'],
            exit(code) {
                state.exitCodes.push(code);
                throw LAUNCHER_EXIT;
            },
            on(event, callback) { state.processListeners.set(event, callback); },
            removeListener(event, callback) {
                assert.strictEqual(
                    state.processListeners.get(event), callback,
                    `removeListener(${event}) must pass the exact registered handler`
                );
                state.processListeners.delete(event);
            },
        },
        require(name) {
            if (name === 'path') return path;
            if (name === 'os') return os;
            if (name === 'fs') return { existsSync: candidate => candidate === expected };
            if (name === 'child_process') return {
                spawn(file, args, options) {
                    assert.strictEqual(file, expected);
                    assert.strictEqual(JSON.stringify(args), '["--version"]');
                    assert.strictEqual(options.stdio, 'inherit');
                    state.spawned = true;
                    return {
                        kill(signal) { state.killedWith.push(signal); },
                        on(event, callback) { state.childListeners.set(event, callback); },
                    };
                },
            };
            throw new Error(`Unexpected module: ${name}`);
        },
    });
    return state;
}

for (const [platform, arch] of [
    ['darwin', 'x64'], ['darwin', 'arm64'], ['linux', 'x64'],
    ['linux', 'arm64'], ['win32', 'x64'],
]) {
    const packageName = `@ccvibe/agy-auth-${platform}-${arch}`;
    const binary = platform === 'win32' ? 'agy-auth.exe' : 'agy-auth';
    const manifest = require(`../npm/${platform}-${arch}/package.json`);
    assert.strictEqual(manifest.name, packageName);
    assert.deepStrictEqual(manifest.os, [platform]);
    assert.deepStrictEqual(manifest.cpu, [arch]);
    assert(manifest.files.includes(binary));
    assert(rootPackage.optionalDependencies[packageName]);

    // Exercise both flat and nested npm package layouts.
    for (const layout of ['flat', 'nested']) {
        const label = `${platform}/${arch}/${layout}`;
        const state = runLauncher(platform, arch, layout);
        assert(state.spawned, `${label}: binary spawned`);

        // Signals are forwarded to the child while it runs.
        assert(state.processListeners.has('SIGINT'), `${label}: SIGINT forwarded`);
        assert(state.processListeners.has('SIGTERM'), `${label}: SIGTERM forwarded`);
        state.emitProcess('SIGINT');
        state.emitProcess('SIGTERM');
        assert.deepStrictEqual(state.killedWith, ['SIGINT', 'SIGTERM'], `${label}`);

        // Normal exit: the child's exit code is passed through untouched and
        // the forwarding listeners are removed before exiting.
        state.emitChild('close', 0, null);
        assert.deepStrictEqual(state.exitCodes, [0], `${label}`);
        assert(!state.processListeners.has('SIGINT'), `${label}: listeners cleaned up`);
        assert(!state.processListeners.has('SIGTERM'), `${label}: listeners cleaned up`);
    }
}

// --- Signal / error handling (layout-independent; one representative combo) ---

// A signal-terminated child exits non-zero, following the 128+signal number
// shell convention (SIGTERM = 15 → 143).
{
    const state = runLauncher('linux', 'x64', 'flat');
    state.emitChild('close', null, 'SIGTERM');
    assert.deepStrictEqual(state.exitCodes, [128 + os.constants.signals.SIGTERM]);
}

// An unrecognized signal name still exits non-zero — never a fake success.
{
    const state = runLauncher('linux', 'x64', 'flat');
    state.emitChild('close', null, 'SIG_NOT_A_REAL_SIGNAL');
    assert.deepStrictEqual(state.exitCodes, [1]);
}

// A spawn failure (missing/unexecutable binary) reports the error and exits 1.
{
    const state = runLauncher('linux', 'x64', 'flat');
    state.emitChild('error', new Error('spawn ENOENT'));
    assert.deepStrictEqual(state.exitCodes, [1]);
}

console.log('Launcher checks passed for all 5 platforms (flat and nested layouts) + signal/error exit codes.');
