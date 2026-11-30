// The customer's prepare actor deploys this exact SDK TokenContract artifact.
// Run from aztec/: node scripts/lab_escrow_token_class_id.mjs
import { getContractClassFromArtifact } from '@aztec-labs/aztec.js/contracts';
import { TokenContract } from '@aztec-labs/noir-contracts.js/Token';

const contractClass = await getContractClassFromArtifact(TokenContract.artifact);
console.log(contractClass.id.toString());
