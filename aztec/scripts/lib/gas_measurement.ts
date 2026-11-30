export interface GasDimensionMeasurement {
    daGas: number;
    l2Gas: number;
}

export interface GasUsedMeasurement {
    totalGas: GasDimensionMeasurement;
    billedGas: GasDimensionMeasurement;
    publicGas: GasDimensionMeasurement;
    teardownGas: GasDimensionMeasurement;
}

export interface ControlledGasMeasurement {
    schema_version: 'aztec_controlled_gas_measurement_v0';
    operation_label: string;
    evidence_classification: 'same_version_controlled_repeat';
    chain_id: string;
    rollup_version: string;
    operation_identity: Record<string, string>;
    simulation_options: {
        includeMetadata: true;
    };
    gasUsed: GasUsedMeasurement;
}

interface GasMeasurementContext {
    operationLabel: string;
    chainId: string | number | bigint;
    rollupVersion: string | number | bigint;
    operationIdentity: Record<string, string>;
}

/**
 * Run one typed, metadata-bearing pre-send simulation and normalize its
 * two-dimensional gas result. The caller retains the interaction and uses it
 * for the intended send immediately after this function returns.
 */
export async function simulateWithGasMetadata<TOptions extends object>(
    simulate: (options: TOptions & { includeMetadata: true }) => Promise<unknown>,
    options: TOptions,
    context: GasMeasurementContext,
): Promise<ControlledGasMeasurement> {
    const result = await simulate({ ...options, includeMetadata: true });
    const resultObject = requireObject(result, `${context.operationLabel}.simulation`);
    const gasUsed = normalizeGasUsed(
        resultObject.gasUsed,
        `${context.operationLabel}.gasUsed`,
    );
    const operationIdentity = normalizeOperationIdentity(
        context.operationIdentity,
        context.operationLabel,
    );
    return {
        schema_version: 'aztec_controlled_gas_measurement_v0',
        operation_label: requireNonEmptyString(
            context.operationLabel,
            'operation_label',
        ),
        evidence_classification: 'same_version_controlled_repeat',
        chain_id: requireNonEmptyString(String(context.chainId), 'chain_id'),
        rollup_version: requireNonEmptyString(
            String(context.rollupVersion),
            'rollup_version',
        ),
        operation_identity: operationIdentity,
        simulation_options: {
            includeMetadata: true,
        },
        gasUsed,
    };
}

export function normalizeGasUsed(value: unknown, label = 'gasUsed'): GasUsedMeasurement {
    const gasUsed = requireObject(value, label);
    return {
        totalGas: normalizeGasDimension(gasUsed.totalGas, `${label}.totalGas`),
        billedGas: normalizeGasDimension(gasUsed.billedGas, `${label}.billedGas`),
        publicGas: normalizeGasDimension(gasUsed.publicGas, `${label}.publicGas`),
        teardownGas: normalizeGasDimension(
            gasUsed.teardownGas,
            `${label}.teardownGas`,
        ),
    };
}

function normalizeGasDimension(
    value: unknown,
    label: string,
): GasDimensionMeasurement {
    const dimension = requireObject(value, label);
    return {
        daGas: requireNonNegativeInteger(dimension.daGas, `${label}.daGas`),
        l2Gas: requireNonNegativeInteger(dimension.l2Gas, `${label}.l2Gas`),
    };
}

function normalizeOperationIdentity(
    identity: Record<string, string>,
    operationLabel: string,
): Record<string, string> {
    const entries = Object.entries(identity);
    if (entries.length === 0) {
        throw new Error(`${operationLabel}.operation_identity must not be empty`);
    }
    return Object.fromEntries(
        entries.map(([key, value]) => [
            requireNonEmptyString(key, `${operationLabel}.operation_identity key`),
            requireNonEmptyString(
                value,
                `${operationLabel}.operation_identity.${key}`,
            ),
        ]),
    );
}

function requireObject(value: unknown, label: string): Record<string, unknown> {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        throw new Error(`${label} must be an object`);
    }
    return value as Record<string, unknown>;
}

function requireNonNegativeInteger(value: unknown, label: string): number {
    if (
        typeof value !== 'number'
        || !Number.isSafeInteger(value)
        || value < 0
    ) {
        throw new Error(`${label} must be a nonnegative safe integer`);
    }
    return value;
}

function requireNonEmptyString(value: string, label: string): string {
    if (value.length === 0) {
        throw new Error(`${label} must not be empty`);
    }
    return value;
}
