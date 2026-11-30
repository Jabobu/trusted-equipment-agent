#!/usr/bin/env node
// Validate the exact host dependency tree; proving assets have a separate native preflight.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const directory = dirname(fileURLToPath(import.meta.url));
const aztecRoot = resolve(directory, '../../../aztec');
const expected = JSON.parse(readFileSync(join(directory, 'dependencies-v6.json'), 'utf8'));
const modulesIndex = process.argv.indexOf('--modules');
if (modulesIndex !== -1 && !process.argv[modulesIndex + 1]) throw new Error('--modules requires a path');
const modules = modulesIndex === -1 ? join(aztecRoot, 'node_modules') : resolve(process.argv[modulesIndex + 1]);
const sha256 = value => createHash('sha256').update(value).digest('hex');
function walk(directory, result = []) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const path = join(directory, entry.name);
    if (entry.isDirectory()) walk(path, result);
    else if (entry.name === 'package.json') {
      const raw = readFileSync(path);
      const parsed = JSON.parse(raw);
      result.push({path: relative(modules, path), name: parsed.name ?? null, version: parsed.version ?? null, package_json_sha256: sha256(raw)});
    }
  }
  return result;
}
const packages = walk(modules).sort((a, b) => a.path.localeCompare(b.path));
const direct = Object.fromEntries(expected.direct_packages.map(name => [name, JSON.parse(readFileSync(join(modules, name, 'package.json'), 'utf8')).version]));
const observed = {
  node_version: process.version,
  package_json_sha256: sha256(readFileSync(join(aztecRoot, 'package.json'))),
  lock_sha256: sha256(readFileSync(join(aztecRoot, 'yarn.lock'))),
  package_count: packages.length,
  package_identity_sha256: sha256(Buffer.from(`${JSON.stringify(packages)}\n`)),
};
const checks = Object.fromEntries(Object.keys(observed).map(key => [key, observed[key] === expected[key]]));
checks.direct_packages = Object.values(direct).every(v => v === '6.0.0');
checks.no_legacy_scope = !packages.some(p => p.path.startsWith('@aztec/') || p.path.includes('/node_modules/@aztec/'));
checks.single_aztec_version = !packages.some(p => (p.name?.startsWith('@aztec-labs/') || p.name?.startsWith('@aztec-foundation/')) && p.version !== '6.0.0');
const report = {schema: 'local_v6_dependency_validation/v1', exact: Object.values(checks).every(Boolean), checks, expected, observed, direct_aztec_dependencies: direct, native_assets: 'Verified separately by the mandatory native proving preflight; no WASM fallback'};
process.stdout.write(`${JSON.stringify(report, null, process.argv.includes('--compact') ? 0 : 2)}\n`);
if (!report.exact) process.exitCode = 1;
