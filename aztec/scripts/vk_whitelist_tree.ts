export * from './lib/vk_whitelist_tree.js';

import { main } from './lib/vk_whitelist_tree.js';

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch((err) => {
        console.error(err);
        process.exit(1);
    });
}
