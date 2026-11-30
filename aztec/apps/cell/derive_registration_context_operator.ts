/** Read the canonical wallet-backed registration operator; accepts no override. */
import { AztecAddress } from "@aztec-labs/aztec.js/addresses";
import { Fr } from "@aztec-labs/aztec.js/fields";
import { readFileSync } from "node:fs";

const context = JSON.parse(readFileSync(process.argv[2], "utf8"));
if (context === null || typeof context !== "object" || Array.isArray(context)) {
  throw new Error("registration context must be a JSON object");
}
if (context.schema_version !== "cell_registration_context_v1") {
  throw new Error("registration context schema mismatch");
}
if (context.status !== "REGISTRY_DEPLOYED_AWAITING_TA_COMMITMENT") {
  throw new Error("registration context status mismatch");
}
if (typeof context.cell_address !== "string" ||
    !/^0x[0-9a-f]{64}$/.test(context.cell_address)) {
  throw new Error("registration context Cell address is not canonical");
}
if (typeof context.cell_operator_address_field !== "string" ||
    !/^0x[0-9a-f]{64}$/.test(context.cell_operator_address_field)) {
  throw new Error("registration context Cell operator field is not canonical");
}
const address = AztecAddress.fromStringUnsafe(context.cell_address);
const operator = Fr.fromString(context.cell_operator_address_field);
if (address.toString() !== context.cell_address) {
  throw new Error("registration context Cell address encoding is not canonical");
}
if (operator.isZero()) {
  throw new Error("registration context Cell operator field is zero");
}
if (!address.toField().equals(operator)) {
  throw new Error("registration context Cell address/operator field mismatch");
}
process.stdout.write(operator.toString());
