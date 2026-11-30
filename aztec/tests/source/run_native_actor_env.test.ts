/**
 * run_native_actor.sh environment and mount rules, exercised on the real
 * script in NATIVE_ACTOR_PRINT_ARGV=1 mode against a staged copy of the Aztec
 * tree with stand-in native binaries. No container is started: a `docker` on
 * PATH that records any call proves it.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
    chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, test } from 'vitest';

const source = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const arm = process.arch === 'arm64';
const NODE_URL = 'http://127.0.0.1:9';

interface Stage {
    root: string;
    aztec: string;
    role: string;
    work: string;
    outside: string;
    bin: string;
    marker: string;
    baseEnv: NodeJS.ProcessEnv;
}

let stage: Stage;

function sha256(path: string): string {
    return createHash('sha256').update(readFileSync(path)).digest('hex');
}

beforeAll(() => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'native-actor-env-')));
    const aztec = join(root, 'aztec');
    mkdirSync(join(aztec, 'scripts/lib'), { recursive: true });
    mkdirSync(join(aztec, 'data'), { recursive: true });
    copyFileSync(join(source, 'scripts/run_native_actor.sh'), join(aztec, 'scripts/run_native_actor.sh'));
    copyFileSync(join(source, 'scripts/lib/native_actor_host_relay.mjs'),
        join(aztec, 'scripts/lib/native_actor_host_relay.mjs'));
    writeFileSync(join(aztec, 'data/vk_whitelist.json'), '{}\n');
    const tools = join(root, 'tools');
    mkdirSync(tools);
    const noir = join(tools, 'noir-execute');
    const bb = join(tools, 'bb');
    writeFileSync(noir, '#!/bin/sh\nexit 0\n');
    writeFileSync(bb, '#!/bin/sh\nexit 1\n');
    chmodSync(noir, 0o755);
    chmodSync(bb, 0o755);
    const pins = { 'noir-execute': sha256(noir), bb: sha256(bb) };
    writeFileSync(join(aztec, 'native-toolchain.json'), JSON.stringify({ linux: { x64: pins, arm64: pins } }));
    const crs = join(root, 'crs');
    mkdirSync(crs);
    const role = join(root, 'role');
    const work = join(role, 'aztec_runtime_state');
    mkdirSync(work, { recursive: true, mode: 0o700 });
    const outside = join(root, 'outside');
    mkdirSync(outside);
    const bin = join(root, 'bin');
    mkdirSync(bin);
    const marker = join(root, 'docker-was-called');
    writeFileSync(join(bin, 'docker'), `#!/bin/sh\ntouch '${marker}'\nexit 1\n`);
    chmodSync(join(bin, 'docker'), 0o755);
    const baseEnv: NodeJS.ProcessEnv = {
        PATH: `${bin}:${dirname(process.execPath)}:/usr/bin:/bin`,
        HOME: root,
        TMPDIR: root,
        NATIVE_ACTOR_NODE: process.execPath,
        NATIVE_NOIR_EXECUTE: noir,
        NATIVE_BB: bb,
        NATIVE_ACTOR_CRS_DIR: crs,
        AZTEC_TSX_WORKDIR: work,
        NATIVE_ACTOR_PRINT_ARGV: '1',
    };
    stage = { root, aztec, role, work, outside, bin, marker, baseEnv };
});

function run(env: NodeJS.ProcessEnv = {}, args: string[] = [],
    actorCommand = ['node', join(stage.aztec, 'actor.mjs'), NODE_URL]) {
    const result = spawnSync('bash', [
        join(stage.aztec, 'scripts/run_native_actor.sh'), '--node', NODE_URL, '--',
        ...actorCommand, ...args,
    ], { env: { ...stage.baseEnv, ...env }, encoding: 'utf8', timeout: 60_000 });
    const argv = result.stdout.split('\0').filter((part, i, all) => i < all.length - 1 || part !== '');
    return { status: result.status, stderr: result.stderr, argv };
}

function pairs(argv: string[], flag: string): string[] {
    return argv.flatMap((value, i) => (value === flag && i + 1 < argv.length ? [argv[i + 1]] : []));
}

// The ARM64 path pins the Node binary's hash, which a test cannot satisfy.
describe.skipIf(arm)('run_native_actor.sh environment and mounts', () => {
    test('prints the docker argv without starting a container', () => {
        const { status, stderr, argv } = run();
        expect(status, stderr).toBe(0);
        expect(argv.slice(0, 3)).toEqual(['docker', 'run', '--rm']);
        expect(pairs(argv, '--workdir')).toEqual([stage.work]);
        expect(pairs(argv, '--mount')).toContain(`type=bind,src=${stage.aztec},dst=${stage.aztec}`);
        expect(pairs(argv, '--mount')).toContain(`type=bind,src=${stage.role},dst=${stage.role}`);
        expect(existsSync(stage.marker)).toBe(false);
    });

    test('forwards the measurement lease, gas-sample switch and timeout by name', () => {
        const { status, stderr, argv } = run({
            TX_MEASUREMENT: '1',
            TX_MEASUREMENT_LEASE_ID: 'deal-1',
            TX_MEASUREMENT_GAS_SIM: '0',
            TX_MEASUREMENT_SIM_TIMEOUT_MS: '500',
            TX_MEASUREMENT_PXE_HOST: 'cell',
        });
        expect(status, stderr).toBe(0);
        const env = pairs(argv, '--env');
        for (const name of ['TX_MEASUREMENT', 'TX_MEASUREMENT_LEASE_ID', 'TX_MEASUREMENT_GAS_SIM',
            'TX_MEASUREMENT_SIM_TIMEOUT_MS', 'TX_MEASUREMENT_PXE_HOST']) {
            expect(env).toContain(name);
        }
        // Values pass by name from the wrapper's own environment, never inlined.
        expect(env.some(e => e.startsWith('TX_MEASUREMENT_LEASE_ID='))).toBe(false);
    });

    test('mounts an AZTEC_VK_WHITELIST_PATH outside the mounted trees read-only and forwards its real path', () => {
        const whitelist = join(stage.outside, 'vk_whitelist.json');
        writeFileSync(whitelist, '{}\n');
        const { status, stderr, argv } = run({ AZTEC_VK_WHITELIST_PATH: whitelist });
        expect(status, stderr).toBe(0);
        expect(pairs(argv, '--mount')).toContain(`type=bind,src=${whitelist},dst=${whitelist},readonly`);
        expect(pairs(argv, '--env')).toContain(`AZTEC_VK_WHITELIST_PATH=${whitelist}`);
    });

    test('explicit --vk-whitelist takes precedence over a stale environment path', () => {
        const stale = '/nonexistent/stale.json';
        const whitelist = join(stage.outside, 'explicit-whitelist.json');
        writeFileSync(whitelist, '{}\n');
        const { status, stderr, argv } = run({ AZTEC_VK_WHITELIST_PATH: stale }, ['--vk-whitelist', whitelist]);
        expect(status, stderr).toBe(0);
        expect(pairs(argv, '--mount')).toContain(`type=bind,src=${whitelist},dst=${whitelist},readonly`);
        expect(pairs(argv, '--vk-whitelist')).toEqual([whitelist]);
        expect(argv.some(arg => arg.includes(stale) || arg.includes('AZTEC_VK_WHITELIST_PATH'))).toBe(false);
    });

    test('uses the existing mount for inputs in a nested action directory', () => {
        const action = join(stage.role, 'action');
        mkdirSync(action);
        const proof = join(action, 'proof.json');
        writeFileSync(proof, '{}\n');
        const { status, stderr, argv } = run({ AZTEC_TSX_EXTERNAL_ROOT: stage.role, AZTEC_TSX_ACTION_DIR: action },
            ['--proof', proof]);
        expect(status, stderr).toBe(0);
        expect(pairs(argv, '--mount').some(mount => mount.includes(action))).toBe(false);
    });

    test('mounts only the sibling comms key from a customer authorization spec', () => {
        const action = join(stage.role, 'authorize');
        mkdirSync(action);
        const keyParent = join(stage.root, 'keys/customer');
        mkdirSync(keyParent, { recursive: true });
        const key = join(keyParent, 'comms-key.json');
        writeFileSync(key, '{}\n');
        const spec = join(action, 'actor-spec.json');
        writeFileSync(spec, JSON.stringify({
            schema: 'lease_acceptance_actor/v1',
            actor: 'apps/client/distributed_client_authorize_open.ts',
            args: ['--comms-private-key', key],
        }));

        const { status, stderr, argv } = run({ AZTEC_TSX_EXTERNAL_ROOT: stage.role, AZTEC_TSX_ACTION_DIR: action }, [],
            ['node', join(stage.aztec, 'scripts/actor_runtime/run_actor.mjs'), spec, NODE_URL]);
        expect(status, stderr).toBe(0);
        const mounts = pairs(argv, '--mount');
        expect(mounts.filter(mount => mount.startsWith(`type=bind,src=${key},`)))
            .toEqual([`type=bind,src=${key},dst=${key},readonly`]);
        expect(mounts.some(mount => mount.startsWith(`type=bind,src=${keyParent},`))).toBe(false);
        expect(mounts.some(mount => mount.startsWith(`type=bind,src=${action},`))).toBe(false);
    });

    test('refuses symlinked, noncanonical, broad or missing action directories', () => {
        const link = join(stage.root, 'action-link');
        symlinkSync(stage.outside, link);
        for (const action of [link, stage.outside + '/.', '/', '/tmp', stage.root, join(stage.root, 'absent')]) {
            const { status, stderr } = run({ AZTEC_TSX_ACTION_DIR: action });
            expect(status).toBe(1);
            expect(stderr).toContain('Actor action directory must be a canonical role-owned directory');
        }
    });

    test('resolves a relative AZTEC_VK_WHITELIST_PATH from the work directory, adding no mount inside the role root', () => {
        writeFileSync(join(stage.work, 'vk_local.json'), '{}\n');
        const { status, stderr, argv } = run({ AZTEC_VK_WHITELIST_PATH: 'vk_local.json' });
        expect(status, stderr).toBe(0);
        expect(pairs(argv, '--env')).toContain(`AZTEC_VK_WHITELIST_PATH=${join(stage.work, 'vk_local.json')}`);
        expect(pairs(argv, '--mount').some(m => m.includes('vk_local.json'))).toBe(false);
    });

    test('adds no mount for the bundled whitelist inside the actor source tree', () => {
        const bundled = join(stage.aztec, 'data/vk_whitelist.json');
        const { status, stderr, argv } = run({ AZTEC_VK_WHITELIST_PATH: bundled });
        expect(status, stderr).toBe(0);
        expect(pairs(argv, '--env')).toContain(`AZTEC_VK_WHITELIST_PATH=${bundled}`);
        expect(pairs(argv, '--mount').some(m => m.includes('vk_whitelist.json'))).toBe(false);
    });

    test('refuses a symlinked AZTEC_VK_WHITELIST_PATH', () => {
        const target = join(stage.outside, 'real.json');
        writeFileSync(target, '{}\n');
        const link = join(stage.outside, 'link.json');
        if (!existsSync(link)) symlinkSync(target, link);
        const { status, stderr, argv } = run({ AZTEC_VK_WHITELIST_PATH: link });
        expect(status).toBe(1);
        expect(stderr).toContain('AZTEC_VK_WHITELIST_PATH must be a regular non-symlink file');
        expect(argv).toEqual([]);
    });

    test('refuses a missing or empty AZTEC_VK_WHITELIST_PATH', () => {
        const missing = run({ AZTEC_VK_WHITELIST_PATH: join(stage.outside, 'absent.json') });
        expect(missing.status).toBe(1);
        expect(missing.stderr).toContain('AZTEC_VK_WHITELIST_PATH does not exist');
        const empty = run({ AZTEC_VK_WHITELIST_PATH: '' });
        expect(empty.status).toBe(1);
        expect(empty.stderr).toContain('AZTEC_VK_WHITELIST_PATH is empty');
    });

    test('forwards LEASE_ACCEPTANCE_AZTEC_DIR only inside the actor source tree', () => {
        const ok = run({ LEASE_ACCEPTANCE_AZTEC_DIR: stage.aztec });
        expect(ok.status, ok.stderr).toBe(0);
        expect(pairs(ok.argv, '--env')).toContain(`LEASE_ACCEPTANCE_AZTEC_DIR=${stage.aztec}`);
        const outside = run({ LEASE_ACCEPTANCE_AZTEC_DIR: stage.outside });
        expect(outside.status).toBe(1);
        expect(outside.stderr).toContain('LEASE_ACCEPTANCE_AZTEC_DIR must be inside the actor source tree');
        const absent = run({ LEASE_ACCEPTANCE_AZTEC_DIR: join(stage.root, 'nope') });
        expect(absent.status).toBe(1);
        expect(absent.stderr).toContain('LEASE_ACCEPTANCE_AZTEC_DIR does not exist');
        expect(existsSync(stage.marker)).toBe(false);
    });
});
