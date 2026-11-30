const timedOutWallets = new WeakSet<object>();

/** Wait for the embedded PXE anchor to reach a mined receipt before reading state. */
export async function waitForReceiptSync(
    wallet: any,
    receipt: any,
    options: { timeoutMs?: number; pollMs?: number } = {},
): Promise<void> {
    const block = receipt?.blockNumber;
    if (block === undefined || block === null || !/^\d+$/.test(String(block))) {
        throw new Error('Cannot sync PXE: mined receipt has no valid block number');
    }
    const target = BigInt(block);
    const pxe = wallet?.pxe;
    if (typeof pxe?.sync !== 'function' || typeof pxe?.getSyncedBlockHeader !== 'function') {
        throw new Error('Cannot sync PXE: embedded wallet sync API is unavailable');
    }
    const timeoutMs = options.timeoutMs ?? 120_000;
    const pollMs = options.pollMs ?? 500;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || !Number.isFinite(pollMs) || pollMs < 0) {
        throw new Error('Invalid PXE sync timeout or poll interval');
    }
    const deadline = Date.now() + timeoutMs;
    let last = 'unknown';
    const timeout = () => {
        timedOutWallets.add(wallet);
        return Object.assign(new Error(`Timed out waiting for PXE to sync receipt block ${target} (last synced ${last})`),
            { code: 'RECEIPT_SYNC_TIMEOUT' });
    };
    const bounded = async <T>(work: Promise<T>): Promise<T> => {
        const remaining = deadline - Date.now();
        if (remaining <= 0) throw timeout();
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
            return await Promise.race([
                work,
                new Promise<never>((_, reject) => { timer = setTimeout(() => reject(timeout()), remaining); }),
            ]);
        } finally {
            if (timer !== undefined) clearTimeout(timer);
        }
    };
    while (true) {
        await bounded(pxe.sync());
        const header: any = await bounded(pxe.getSyncedBlockHeader());
        const number = header?.getBlockNumber?.();
        if (number === undefined || !/^\d+$/.test(String(number))) {
            throw new Error('Cannot sync PXE: synced header has no valid block number');
        }
        last = String(number);
        if (BigInt(number) >= target) return;
        await bounded(new Promise(resolve => setTimeout(resolve, Math.min(pollMs, Math.max(0, deadline - Date.now())))));
    }
}

/** Do not let a stuck PXE operation hide the sync timeout during actor cleanup.
 * Actor entry points exit on error, which ends any still-running operation.
 */
export async function stopWalletAfterReceiptSync(wallet: any, timeoutMs = 1_000): Promise<void> {
    if (!timedOutWallets.has(wallet)) {
        await wallet.stop();
        return;
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
        await Promise.race([
            Promise.resolve().then(() => wallet.stop()),
            new Promise<void>(resolve => { timer = setTimeout(resolve, timeoutMs); }),
        ]);
    } catch {
        // Preserve the sync timeout as the actor's error.
    } finally {
        if (timer !== undefined) clearTimeout(timer);
    }
}
