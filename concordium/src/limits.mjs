import { open } from 'node:fs/promises';
import { check, httpUrl } from './config.mjs';

export const CARD_LIMIT = 1024 * 1024;
export const REPORT_LIMIT = 8 * CARD_LIMIT;

// Bound the decoded stream as well as Content-Length (which can be absent or compressed).
export async function* boundedChunks(response, limit = CARD_LIMIT) {
  if (Number(response.headers.get('content-length')) > limit) {
    await response.body?.cancel();
    throw new Error('Response exceeds byte limit');
  }
  let total = 0;
  for await (const chunk of response.body ?? []) {
    total += chunk.byteLength;
    check(total <= limit, 'Response exceeds byte limit');
    yield chunk;
  }
}
export async function responseBytes(response, limit) {
  const parts = [];
  for await (const part of boundedChunks(response, limit)) parts.push(part);
  return Buffer.concat(parts);
}
export async function responseJson(response, limit) {
  return JSON.parse(await responseBytes(response, limit));
}
export async function fileBytes(path, limit) {
  const file = await open(path, 'r');
  try {
    check((await file.stat()).size <= limit, 'File exceeds byte limit');
    const parts = [];
    let size = 0;
    for await (const part of file.createReadStream({ autoClose: false })) {
      size += part.length;
      check(size <= limit, 'File exceeds byte limit');
      parts.push(part);
    }
    return Buffer.concat(parts);
  } finally { await file.close(); }
}
export function validateCard(bytes) {
  check(Buffer.byteLength(bytes) <= CARD_LIMIT, 'Agent Card exceeds byte limit');
  let card;
  try { card = JSON.parse(bytes); } catch { throw new Error('Invalid Agent Card JSON'); }
  check(card && ['name', 'version', 'description', 'url'].every(k => typeof card[k] === 'string' && card[k].trim()) &&
    card.capabilities && typeof card.capabilities === 'object' && !Array.isArray(card.capabilities) &&
    Array.isArray(card.skills) && card.skills.every(s => s && ['id','name'].every(k => typeof s[k] === 'string' && s[k])),
    'Invalid Agent Card');
  if (card.protocolVersion === '0.3.0') {
    check(typeof card.preferredTransport === 'string' && card.preferredTransport.trim() &&
      [card.defaultInputModes, card.defaultOutputModes].every(modes =>
        Array.isArray(modes) && modes.length && modes.every(m => typeof m === 'string' && m.trim())) &&
      card.skills.every(skill => typeof skill.description === 'string' && Array.isArray(skill.tags) &&
        skill.tags.every(tag => typeof tag === 'string')), 'Invalid A2A Agent Card');
  }
  httpUrl(card.url);
  return card;
}
