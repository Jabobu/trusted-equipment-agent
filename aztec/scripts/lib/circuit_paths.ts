import { join } from 'node:path';

export const AZTEC_CIRCUIT_TARGET_DIR_ENV = 'AZTEC_CIRCUIT_TARGET_DIR';
export const DEFAULT_CIRCUIT_TARGET_DIR = 'circuit/target';

export function circuitTargetDir(): string {
    const configured = process.env[AZTEC_CIRCUIT_TARGET_DIR_ENV]?.trim();
    return configured && configured.length > 0
        ? configured
        : DEFAULT_CIRCUIT_TARGET_DIR;
}

export function circuitTargetPath(filename: string): string {
    if (filename.includes('/') || filename.includes('\\')) {
        throw new Error(`circuit target filename must not include path separators: ${filename}`);
    }
    return join(circuitTargetDir(), filename);
}
