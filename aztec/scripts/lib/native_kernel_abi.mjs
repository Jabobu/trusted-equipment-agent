// Adapter for the two synchronous ABI hooks used by the pinned protocol's
// kernel converters. Only NativePXESimulator consumes this input descriptor.
// noir-execute reads the real ABI and produces both the solved map and return.
const inputTag = Symbol.for('secure-leasing.native-kernel-input.v6');
const outputTag = Symbol.for('secure-leasing.native-kernel-output.v6');

export function abiEncode(abi, inputs, returnValue) {
    if (abi.abi_version !== 1 || returnValue != null) throw new Error('Unsupported native kernel ABI request');
    return Object.freeze({ [inputTag]: abi, inputs });
}

export function kernelInputsFor(request, abi) {
    if (!request || !(inputTag in request)) return undefined;
    if (request[inputTag] !== abi) throw new Error('Kernel input ABI changed before native execution');
    return request.inputs;
}

export function bindKernelReturn(witness, abi, value) {
    if (abi.return_type && value == null) throw new Error('Missing native kernel return value');
    Object.defineProperty(witness, outputTag, { value: { abi, value } });
}

export function abiDecode(abi, witness) {
    const output = witness[outputTag];
    if (!output || output.abi !== abi) throw new Error('Cannot decode an unrelated native kernel result');
    return { return_value: output.value };
}
