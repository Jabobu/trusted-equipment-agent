import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, test } from 'vitest';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { createECDH } from 'node:crypto';

import { main, parseArgs } from '../../apps/cell/distributed_cell_opening_package.js';
import { buildOpeningRequestV1, openingRequestHash } from '../../scripts/lib/atomic_attestation_protocol.js';

const tempDirs: string[] = [];

function tempJson(name: string, value: unknown): string {
    const dir = mkdtempSync(join(tmpdir(), 'distributed-opening-package-test-'));
    tempDirs.push(dir);
    const path = join(dir, name);
    writeFileSync(path, `${JSON.stringify(value)}\n`, 'utf8');
    return path;
}

afterEach(() => {
    for (const dir of tempDirs.splice(0)) {
        rmSync(dir, { recursive: true, force: true });
    }
});

describe('distributed Cell OpeningRequest input validation', () => {
    test('accepts explicit identity and requires the provider TLS settings', () => {
        const common = ['--manifest', 'provider.json', '--opening-request', 'request.json',
            '--comms-private-key', 'key.json', '--run-id', 'run-1', '--deal-id', '01'];
        expect(() => parseArgs(common)).toThrow('missing required --manifest-out');
        expect(() => parseArgs([...common, '--manifest-out', 'out.json'])).toThrow('missing required --coordinator-tls-cert');
        const args = parseArgs([...common, '--manifest-out', 'out.json',
            '--coordinator-tls-cert', 'cert.pem', '--coordinator-tls-host', 'cell', '--coordinator-tls-port', '9443']);
        expect(args.runId).toBe('run-1');
        expect(args.dealId).toBe('01');
        expect(() => parseArgs(common.slice(0, -2))).toThrow('--run-id and --deal-id must be provided together');
    });

    test('requires the OpeningRequest command argument', async () => {
        await expect(main([
            '--manifest',
            '/unused/manifest.json',
            '--comms-private-key',
            '/unused/comms-key.json',
        ])).rejects.toThrow('missing required --opening-request');
    });

    test('rejects a malformed OpeningRequest artifact before actor work', async () => {
        const manifest = tempJson('deployment_manifest.json', {});
        const openingRequest = tempJson('OpeningRequest.json', {
            schema_version: 'mfg_opening_request_artifact/v1',
            status: 'BROKEN',
        });

        await expect(main([
            '--manifest',
            manifest,
            '--opening-request',
            openingRequest,
            '--comms-private-key',
            '/unused/comms-key.json',
        ])).rejects.toThrow('opening request artifact must be OUTSTANDING v1');
    });

    test('checks explicit deal ID against the request before any TEE work', async () => {
        const ecdh = createECDH('prime256v1');
        ecdh.setPrivateKey(Buffer.alloc(32, 1));
        const request = buildOpeningRequestV1({
            dealId: new Fr(1n), chainContext: new Fr(2n), registryAddress: new Fr(3n),
            registryRoot: new Fr(4n), registeredCellLeaf: new Fr(5n),
            clientAuthorizationPublicKey: ecdh.getPublicKey(undefined, 'uncompressed').subarray(1),
        });
        const manifest = tempJson('provider.json', {});
        const openingRequest = tempJson('request.json', {
            schema_version: 'mfg_opening_request_artifact/v1', status: 'OUTSTANDING',
            opening_request_hex: request.toString('hex'), opening_request_hash: openingRequestHash(request).toString('hex'),
        });
        const args = ['--manifest', manifest, '--opening-request', openingRequest,
            '--comms-private-key', '/unused/key.json', '--run-id', 'run-1',
            '--deal-id', new Fr(2n).toBuffer().toString('hex'), '--manifest-out', '/unused/out.json',
            '--coordinator-tls-cert', '/unused/cert.pem', '--coordinator-tls-host', 'cell', '--coordinator-tls-port', '9443'];
        await expect(main(args)).rejects.toThrow('deal ID differs from opening request');
    });

    test('checks provider Registry selection before any TEE work', async () => {
        const ecdh = createECDH('prime256v1');
        ecdh.setPrivateKey(Buffer.alloc(32, 1));
        const hex = (n: bigint) => new Fr(n).toBuffer().toString('hex');
        const request = buildOpeningRequestV1({
            dealId: new Fr(1n), chainContext: new Fr(2n), registryAddress: new Fr(3n),
            registryRoot: new Fr(4n), registeredCellLeaf: new Fr(5n),
            clientAuthorizationPublicKey: ecdh.getPublicKey(undefined, 'uncompressed').subarray(1),
        });
        const manifest = tempJson('provider.json', {
            registry: { registered_cell_leaf: hex(5n), chain_context: hex(2n),
                registry_root: hex(9n), admission_profile_commitment: hex(6n) },
            deployed: { registry_address: `0x${hex(3n)}` },
            availability: { cell_commitment: hex(7n), availability_epoch_snapshot: hex(8n) },
        });
        const openingRequest = tempJson('request.json', {
            schema_version: 'mfg_opening_request_artifact/v1', status: 'OUTSTANDING',
            opening_request_hex: request.toString('hex'), opening_request_hash: openingRequestHash(request).toString('hex'),
        });
        const certDir = mkdtempSync(join(tmpdir(), 'distributed-opening-package-cert-'));
        tempDirs.push(certDir);
        const cert = join(certDir, 'cert.pem');
        writeFileSync(cert, '-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n');
        await expect(main(['--manifest', manifest, '--opening-request', openingRequest,
            '--comms-private-key', '01'.repeat(32), '--run-id', 'run-1', '--deal-id', hex(1n),
            '--manifest-out', '/unused/out.json', '--coordinator-tls-cert', cert,
            '--coordinator-tls-host', 'cell', '--coordinator-tls-port', '9443', '--tee-helper', '/unused/tee-helper', '--no-sudo',
        ])).rejects.toThrow('opening request does not match the current Registry selection');
    });
});
