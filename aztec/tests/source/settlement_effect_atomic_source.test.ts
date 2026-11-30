import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
// Regression (R4 review, Sol P2): settlement effects and dispute reports are published atomically
// (temporary file, fsync, rename), so an interrupted original write cannot leave a truncated effect
// that blocks reconciliation.
const root = resolve(__dirname, '../..');
const actors = ['apps/client/distributed_client_close_finalize.ts', 'apps/client/distributed_client_zero_work_close.ts',
    'apps/client/distributed_client_zero_work_finalize.ts'];
describe('settlement effect writes', () => {
    it.each(actors)('%s never writes its effect directly', actor => {
        const source = readFileSync(resolve(root, actor), 'utf8');
        expect(source).not.toMatch(/writeFileSync\(\s*outPath/);
        expect(source).toMatch(/writeReadbackEffect\(outPath, manifest\)/);
    });
    it('dispute reports and manifests use the atomic writer', () => {
        const source = readFileSync(resolve(root, 'apps/cell/distributed_cell_dispute.ts'), 'utf8');
        const body = source.slice(source.indexOf('function writeJson('), source.indexOf('function writeReadbackReport('));
        expect(body).toContain('writeReadbackReport(path, value)');
        expect(body).not.toContain('writeFileSync');
    });
});
