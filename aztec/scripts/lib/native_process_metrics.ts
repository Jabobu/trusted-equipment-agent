/** Sample the whole proving process tree, including the native ACVM and bb children. */
import { readFileSync } from 'node:fs';
let peakKiB = 0;
let samples = 0;

function processTreeRssKiB(pid = process.pid, seen = new Set<number>()): number {
    if (seen.has(pid)) return 0;
    seen.add(pid);
    try {
        const status = readFileSync(`/proc/${pid}/status`, 'utf8');
        const rss = Number(status.match(/^VmRSS:\s+(\d+)\s+kB$/m)?.[1] ?? 0);
        const children = readFileSync(`/proc/${pid}/task/${pid}/children`, 'utf8').trim();
        return rss + (children ? children.split(/\s+/).reduce((total, child) => total + processTreeRssKiB(Number(child), seen), 0) : 0);
    } catch { return 0; } // A sampled child may exit while /proc is being read.
}

export function sampleNativeProcessTree() {
    const rss = processTreeRssKiB();
    peakKiB = Math.max(peakKiB, rss);
    samples++;
}
export function measureNativeProcessTree(): () => void {
    sampleNativeProcessTree();
    const timer = setInterval(sampleNativeProcessTree, 50);
    timer.unref();
    return () => { clearInterval(timer); sampleNativeProcessTree(); };
}
export function nativeProcessTreeMetrics() {
    sampleNativeProcessTree();
    return {
        peakProcessTreeRssMb: Math.round(peakKiB / 1024),
        processTreeMemorySamples: samples,
        processTreeMemoryMethod: 'Linux /proc descendant VmRSS sum, sampled every 50ms; includes Node and native children',
    };
}
