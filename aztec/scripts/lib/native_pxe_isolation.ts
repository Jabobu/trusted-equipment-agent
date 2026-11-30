import { readFile, readdir } from 'node:fs/promises';

/** Verify the dedicated actor runner and an interface-free network namespace. */
export async function assertNativeActorIsolation(): Promise<void> {
    if (process.platform !== 'linux') throw new Error('Native PXE requires Linux namespace isolation');
    if ((globalThis as any)[Symbol.for('secure-leasing.native-wasm-disabled')] !== true) {
        throw new Error('Native PXE requires the process-wide WebAssembly guard');
    }
    const interfaces = await readdir('/sys/class/net');
    const pid1 = (await readFile('/proc/1/cmdline')).toString('utf8').split('\0');
    if (interfaces.length !== 1 || interfaces[0] !== 'lo' ||
        !pid1.some(part => part.endsWith('/scripts/lib/native_actor_proxy.mjs'))) {
        throw new Error('Native PXE requires the isolated role-owned native actor container');
    }
}
