import { readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { pathToFileURL } from 'node:url';
import { extensionUri, hardwareProfileHash, measurements, verifyPlatformAttestationV1 } from '../worker/src/browser/attestation.js';

export const profileFile = new URL('../data/hardware-profile.cell-1.json', import.meta.url);
export const reportFile = new URL('../data/step1-20261202-214853/report.json', import.meta.url);
const verified = {
  ta_uuid: '877663a7-e7d8-4e3d-82f9-0c1b078f3075',
  ta_binary_sha256: '81112b1edc9095fabbeafef179fc638a809c28e6f8038eff16c78f79bbcf7deb',
  receipt_issuer_certification: {
    certificate_sha256: 'db27a6295c0a95aa5d7ece63a831e9d7dede2a45bcb0964e7b306d563b5a02fb',
    measurement_policy_sha256: '9384aa03127519cf924b4a1a3ea3a54a3b4311c8c993bfb6a9afa6744c96ec16',
    preserved_receipt_xy_sha256: 'bd3609af3e94cc146a011c4d345438df7d6363481790f7db49f52b35ab3b9477',
  },
};
export async function deriveProfile(report, commissioning = verified) {
  if (report.source !== 'jetson_optee_live') throw Error('Expected live commissioning report');
  const att = await verifyPlatformAttestationV1(report.platform_attestation_evidence_hex);
  if (commissioning.ta_uuid !== verified.ta_uuid || commissioning.ta_uuid.replaceAll('-', '') !== att.ta_uuid ||
      commissioning.ta_binary_sha256 !== verified.ta_binary_sha256) throw Error('Commissioning TA mismatch');
  const reference = { ta_binary_sha256: commissioning.ta_binary_sha256 };
  for (const [key, expected] of Object.entries(verified.receipt_issuer_certification)) {
    if (commissioning.receipt_issuer_certification?.[key] !== expected) throw Error('Commissioning mismatch: ' + key);
    reference[key] = expected;
  }
  const { device_id, attestation_key_id, attestation_public_key, receipt_public_key, ta_uuid } = att;
  const profile = { v: 1, robot_id: 'cell-1', endorsement: 'operator_cis8004_pin',
    device_id, attestation_key_id, attestation_public_key, receipt_public_key, ta_uuid,
    measurements: Object.fromEntries(measurements.map(k => [k, att[k]])), commissioning_reference: reference };
  await hardwareProfileHash(profile);
  return profile;
}
export async function endorsedCard(card, profile = JSON.parse(readFileSync(profileFile))) {
  const extensions = (card.capabilities.extensions ?? []).filter(e => e.uri !== extensionUri);
  extensions.push({ uri: extensionUri, required: false,
    description: 'Operator-endorsed Jetson OP-TEE hardware profile for cell-1 (pinned by CIS-8004 card SHA-256; independent buyers should pin their own expected profile)',
    params: { hardware_profile_sha256: await hardwareProfileHash(profile), profile } });
  const { authentication, ...metadata } = card;
  return JSON.stringify({ ...metadata, url: new URL('/a2a', card.url).href, protocolVersion: '0.3.0',
    preferredTransport: 'JSONRPC', defaultInputModes: ['text/markdown', 'application/json'],
    defaultOutputModes: ['text/markdown', 'application/json'], capabilities: { ...card.capabilities, extensions } }, null, 2);
}
if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const { values } = parseArgs({ options: { commissioning: { type: 'string' } } });
  const path = values.commissioning ?? process.env.COMMISSIONING_FILE;
  const profile = await deriveProfile(JSON.parse(readFileSync(reportFile)), path && JSON.parse(readFileSync(path)));
  writeFileSync(profileFile, JSON.stringify(profile, null, 2) + '\n');
  console.log(await hardwareProfileHash(profile));
}
