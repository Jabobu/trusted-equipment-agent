import { publishValidatedLabOemCeremony } from '../../scripts/lib/admission_authority.js';
import { parseInspectionArgs } from './inspect_admission.js';

async function main(): Promise<void> {
    const argv = process.argv.slice(2);
    const index = argv.indexOf('--transaction-name');
    if (index < 0 || !argv[index + 1]) {
        throw new Error('--transaction-name is required for explicit human-approved publication');
    }
    const transactionName = argv[index + 1];
    argv.splice(index, 2);
    const args = parseInspectionArgs(argv);
    const result = await publishValidatedLabOemCeremony(
        { mode: 'production', ...args },
        transactionName,
    );
    console.log('LAB_OEM_D3_RECOVERED_TRANSACTION_PUBLISHED');
    console.log(`CEREMONY_ID=${result.ceremonyId}`);
    console.log(`FINAL_CEREMONY_DIRECTORY=${result.finalDirectory}`);
    console.log(`CERTIFICATE_SHA256=${result.certificateSha256}`);
    console.log(`WITNESS_TRANSPORT_SHA256=${result.witnessSha256}`);
    console.log(`AUTHORITY_PUBLIC_KEY_SHA256=${result.oemPublicKeyHash}`);
    console.log(`CEREMONY_MANIFEST_SHA256=${result.manifestSha256}`);
    console.log('PRIVATE_VALUES_LOGGED=false');
}

main().catch(error => {
    console.error(`LAB_OEM_D3_RECOVERY_PUBLICATION_FAILED: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
});
