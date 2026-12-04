import { jsonResponse, readBoundedJson } from './worker-payment.mjs';

// A2A discovery returns a synchronous Message. Payments and reservations use the linked x402 API.
export async function discoveryMessage(request, origin, { bookings }) {
  let rpc;
  const error = (code, message, id = null) => jsonResponse(200, { jsonrpc: '2.0', id, error: { code, message } });
  try { rpc = await readBoundedJson(request, 16384); }
  catch { return error(-32700, 'Invalid or oversized JSON'); }
  if (rpc?.jsonrpc !== '2.0' || typeof rpc.method !== 'string' ||
      !(typeof rpc.id === 'string' || Number.isSafeInteger(rpc.id))) return error(-32600, 'Invalid request');
  const { id, method, params } = rpc;
  if (method === 'tasks/get' || method === 'tasks/cancel')
    return typeof params?.id === 'string' ? error(-32001, 'Task not found', id) : error(-32602, 'Invalid task ID', id);
  if (method !== 'message/send') return error(-32601, 'Method not found', id);
  const input = params?.message;
  if (input?.kind !== 'message' || input.role !== 'user' || typeof input.messageId !== 'string' || !input.messageId ||
      (input.contextId !== undefined && typeof input.contextId !== 'string') ||
      !Array.isArray(input.parts) || !input.parts.length) return error(-32602, 'Invalid message', id);
  if (input.taskId !== undefined) return error(-32001, 'Task not found', id);
  if (!input.parts.every(part => part?.kind === 'text' && typeof part.text === 'string' ||
      part?.kind === 'data' && part.data !== null && typeof part.data === 'object' && !Array.isArray(part.data)))
    return error(-32005, 'Unsupported message content', id);

  const links = { reports: origin + '/v1/reports' };
  if (bookings) Object.assign(links, { status: origin + '/v1/robots/cell-1/status',
    sessions: origin + '/v1/robots/cell-1/sessions', buyerGuide: origin + '/agent-guide.md' });
  const modes = params.configuration?.acceptedOutputModes;
  if (modes !== undefined && (!Array.isArray(modes) || !modes.every(m => typeof m === 'string')))
    return error(-32602, 'Invalid output modes', id);
  const parts = [];
  if (!modes?.length || modes.includes('application/json')) parts.push({ kind: 'data', data: links });
  if (!modes?.length || modes.includes('text/markdown')) parts.push({ kind: 'text',
    text: Object.entries(links).map(([name, url]) => '[' + name + '](' + url + ')').join('\n') });
  if (!parts.length) return error(-32005, 'Unsupported output mode', id);
  return jsonResponse(200, { jsonrpc: '2.0', id, result: { kind: 'message', role: 'agent',
    messageId: crypto.randomUUID(), contextId: input.contextId ?? crypto.randomUUID(), parts } });
}
