import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';

import {
    normalizeGasUsed,
    simulateWithGasMetadata,
} from '../../scripts/lib/gas_measurement.js';

const publishSource = readFileSync(
    new URL('../../apps/neutral/distributed_publish_contract_classes.ts', import.meta.url),
    'utf8',
);
const utilsSource = readFileSync(
    new URL('../../scripts/lib/utils.ts', import.meta.url),
    'utf8',
);

const gasUsed = {
    totalGas: { daGas: 11, l2Gas: 22 },
    billedGas: { daGas: 12, l2Gas: 23 },
    publicGas: { daGas: 13, l2Gas: 24 },
    teardownGas: { daGas: 14, l2Gas: 25 },
};

describe('Task 28G.1 setup-mana measurement source', () => {
    it('forces includeMetadata and preserves separate DA/L2 dimensions', async () => {
        const simulate = vi.fn(async (_options: {
            from: string;
            fee: { paymentMethod: string };
            includeMetadata: true;
        }) => ({ gasUsed }));

        const result = await simulateWithGasMetadata(
            simulate,
            { from: 'fixture', fee: { paymentMethod: 'SponsoredFPC' } },
            {
                operationLabel: 'fixture_operation',
                chainId: 31337,
                rollupVersion: 2970230768,
                operationIdentity: { artifact_hash: '0x01' },
            },
        );

        expect(simulate).toHaveBeenCalledOnce();
        expect(simulate.mock.calls[0][0]).toMatchObject({
            includeMetadata: true,
            from: 'fixture',
            fee: { paymentMethod: 'SponsoredFPC' },
        });
        expect(result.simulation_options.includeMetadata).toBe(true);
        expect(result.gasUsed.billedGas).toEqual({ daGas: 12, l2Gas: 23 });
        expect(result.evidence_classification).toBe(
            'same_version_controlled_repeat',
        );
    });

    it.each([
        undefined,
        {},
        {
            totalGas: { daGas: 1, l2Gas: 2 },
            billedGas: { daGas: 1, l2Gas: 2 },
            publicGas: { daGas: 1, l2Gas: 2 },
        },
        {
            ...gasUsed,
            billedGas: { daGas: -1, l2Gas: 2 },
        },
        {
            ...gasUsed,
            publicGas: { daGas: 1.5, l2Gas: 2 },
        },
    ])('fails closed on absent or malformed gasUsed: %j', malformed => {
        expect(() => normalizeGasUsed(malformed)).toThrow();
    });

    it('uses one interaction for class simulation and its intended send', () => {
        const interaction = publishSource.indexOf(
            'const interaction = await publishContractClass(wallet, item.artifact);',
        );
        const simulation = publishSource.indexOf(
            'interaction.simulate(simulationOptions)',
            interaction,
        );
        const send = publishSource.indexOf(
            'interaction.send(sendOpts)',
            simulation,
        );

        expect(interaction).toBeGreaterThan(-1);
        expect(simulation).toBeGreaterThan(interaction);
        expect(send).toBeGreaterThan(simulation);
        expect(publishSource).toContain(
            'measurement mode requires unpublished class',
        );
    });

    it('uses one account deploy method for metadata simulation and send', () => {
        const deployMethod = utilsSource.indexOf(
            'const deployMethod = await account.getDeployMethod();',
        );
        const simulation = utilsSource.indexOf(
            'deployMethod.simulate(simulationOptions)',
            deployMethod,
        );
        const send = utilsSource.indexOf(
            'deployMethod.send(deployOptions)',
            simulation,
        );

        expect(deployMethod).toBeGreaterThan(-1);
        expect(simulation).toBeGreaterThan(deployMethod);
        expect(send).toBeGreaterThan(simulation);
    });

    it('freezes exactly the five approved operation labels', () => {
        const requiredBlock = publishSource.slice(
            publishSource.indexOf('const requiredLabels = ['),
            publishSource.indexOf('const labels = measurementRecords.map'),
        );
        const labels = [
            'class_publisher_account_deploy',
            'publish_class_DeviceRegistry',
            'publish_class_ManufacturingChannel',
            'jetson_cell_account_deploy',
            'client_account_deploy',
        ];

        for (const label of labels) {
            expect(requiredBlock.match(new RegExp(`'${label}'`, 'g'))).toHaveLength(1);
        }
        expect(requiredBlock.match(/_deploy'|publish_class_/g)).toHaveLength(5);
    });

});
