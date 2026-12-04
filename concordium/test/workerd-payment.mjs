// workerd routes outbound fetches to this service. No external payment is submitted.
import { RobotBookingDO, handleRobotRoutes } from './robot-booking.mjs';
import worker from './index.mjs';
import { encodeBase64Json } from './worker-payment.mjs';
import fixture from 'fixture';
export { RobotBookingDO };

const { quote, fields, signed, secret, browser, prepared, bundle } = fixture;
const tx = signed.payment.payload.signedTransaction;
const transaction = 'ab'.repeat(32);
export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.hostname === 'redirect.test') return Response.redirect('https://unexpected.test/', 307);
    if (url.pathname === '/prepare') {
      const { paymentRequirements, resource, sender } = await request.json();
      if (resource !== prepared.receipt.resource || sender !== tx.header.sender ||
          JSON.stringify(paymentRequirements) !== JSON.stringify(quote.accepts[0])) throw Error('Wrong prepare request');
      return Response.json(prepared);
    }
    if (url.pathname === '/verify') return Response.json({ isValid: true, payer: tx.header.sender });
    if (url.pathname === '/v0/health') return Response.json({ healthy: true, lastFinalTime: new Date().toISOString() });
    if (url.pathname === '/settle') return Response.json({ success: true, network: fields.network,
      payer: tx.header.sender, transaction });
    if (url.pathname.endsWith(transaction)) return Response.json({ status: 'finalized', outcome: 'success',
      transactionHash: transaction, sender: tx.header.sender, to: fields.pay_to, amount: fields.amount,
      sponsor: { sponsor: fields.fee_payer } }); // Exercise history fallback under workerd.
    if (url.pathname.startsWith('/v1/accTransactions/')) return Response.json({ transactions: [{ id: 1,
      transactionHash: transaction, origin: { type: 'self' }, details: { type: 'transferWithMemo',
        memo: (browser ? prepared.transaction : tx).payload.memo.slice(4) } }] });
    throw new Error('Unexpected outbound request');
  },
  async test(_, env) {
    const stub = env.ROBOT_BOOKING.getByName(quote.robot_id);
    await stub.transition('poll', { controller_ready: true, ta_state: 'idle' });
    await stub.transition('reserve', { ...quote, fields });
    const { command } = await stub.transition('poll', { controller_ready: true, ta_state: 'idle' });
    const attested = await handleRobotRoutes(new Request(new URL('/internal/robots/cell-1/result', quote.resource.url), {
      method: 'POST', headers: { Authorization: 'Bearer test' }, body: JSON.stringify({ ...command,
        ta_state: 'idle', opening_attestation_hex: quote.opening_attestation_hex }) }), { ...env, RELAY_TOKEN: 'test' });
    if ((await attested.json()).attestation_state !== 'verified') throw Error('Worker attestation failed');
    if (browser) {
      for (const path of ['/checkout.js', '/session-terms.js', '/attestation.js']) {
        const module = await worker.fetch(new Request(new URL(path, quote.resource.url)), env);
        if (module.status !== 200 || module.headers.get('content-type') !== 'text/javascript; charset=utf-8' ||
            !(await module.text()).includes('export ')) throw Error('Missing Worker module ' + path);
      }
      const path = quote.resource.url.slice(0, -3);
      const settings = { ...env, PAY_TO: fields.pay_to, RELAY_TOKEN: 'test' };
      const post = async (url, body) => {
        const response = await handleRobotRoutes(new Request(url, { method: 'POST', body: JSON.stringify(body),
          headers: { 'X-Session-Secret': secret, Authorization: 'Bearer test' } }), settings);
        if (response.status !== 200) throw Error('Unexpected response ' + response.status);
        return response.json();
      };
      const prep = await post(path + 'prepare', { sender: tx.header.sender });
      if (prep.expected_memo !== prepared.transaction.payload.memo) throw Error('Wrong memo');
      const settled = await post(path + 'submit', {});
      if (settled.booking_state !== 'IN_USE') throw Error('Did not recover payment');
      const relay = new URL('/internal/robots/cell-1/', path).href;
      for (const type of ['open_and_move', 'move', 'close']) {
        if (type === 'move') await post(path + 'moves', { move: 'B', idempotency_key: 'move-b' });
        if (type === 'close') await post(path + 'close', {});
        const { command } = await post(relay + 'poll', { ta_state: 'active', controller_ready: true });
        if (command.type !== type || (type === 'open_and_move' && (command.payment_mode !== 'sponsor_first' ||
            command.prepare_ticket !== prep.ticket))) throw Error('Wrong relay command');
        await post(relay + 'result', { ...command, verdict: 'CONFORMANT', ta_state: type === 'close' ? 'idle' : 'active',
          bundle: { ...bundle, receipts: bundle.receipts.slice(0, type === 'open_and_move' ? 2 : 3),
            terminal_receipt: type === 'close' ? bundle.terminal_receipt : undefined } });
      }
      if ((await stub.transition('detail', quote)).booking_state !== 'AVAILABLE') throw Error('Did not release session');
      return;
    }
    const pay = extra => handleRobotRoutes(new Request(quote.resource.url, { method: 'POST', headers: {
      'X-Session-Secret': secret, 'payment-signature': encodeBase64Json(signed.payment),
      'x-purchase-commitment': encodeBase64Json(signed.commitment) } }), { ...env, PAY_TO: fields.pay_to, ...extra });
    try {
      await pay({ FACILITATOR_URL: 'https://redirect.test' });
      throw new Error('accepted redirect');
    } catch (error) {
      if (error.status !== 502 || !error.message.includes('redirect')) throw error;
    }
    const result = await pay({});
    if (result.status !== 200 || (await result.json()).booking_state !== 'IN_USE')
      throw new Error('Session payment did not finalize');
  },
};
