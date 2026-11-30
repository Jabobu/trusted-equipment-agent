// This module is substituted only for the node's pinned blob-client factory.
export * from '/usr/src/yarn-project/node_modules/@aztec-labs/blob-client/dest/client/index.js';
export async function createBlobClientWithFileStores() {
  if (!globalThis.__stageEBlobClient) throw Error('guarded durable blob client not installed');
  return globalThis.__stageEBlobClient;
}
