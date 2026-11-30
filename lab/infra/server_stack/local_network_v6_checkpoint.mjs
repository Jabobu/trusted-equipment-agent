// Validate the pinned v6 BlockResponse shape without accepting object coercion.
export function checkpointFromBlock(number, block) {
  if (!Number.isSafeInteger(number) || number < 0) throw Error('invalid L2 block height');
  if (number === 0) return {number:0,hash:null};
  if (!block || Number(block.number)!==number || !block.hash || typeof block.hash.toString!=='function') throw Error('invalid L2 block response');
  const hash=block.hash.toString();
  if (typeof hash!=='string' || !/^0x[0-9a-f]{64}$/i.test(hash)) throw Error('invalid L2 block hash');
  return {number,hash:hash.toLowerCase()};
}
