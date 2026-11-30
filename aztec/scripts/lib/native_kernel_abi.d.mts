import type { Abi, InputMap, InputValue, WitnessMap } from '@aztec-foundation/noir-types';

export function kernelInputsFor(request: unknown, abi: Abi): InputMap | undefined;
export function bindKernelReturn(witness: WitnessMap, abi: Abi, value: InputValue | null): void;
