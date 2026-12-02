// workerd routes outbound fetches to this service. No external payment is submitted.
import { RobotBookingDO, handleRobotRoutes } from './robot-booking.mjs';
import { encodeBase64Json } from './worker-payment.mjs';
import fixture from 'fixture';
export { RobotBookingDO };

const { quote, fields, signed, secret } = fixture;
const tx = signed.payment.payload.signedTransaction;
const transaction = 'ab'.repeat(32);
export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.hostname === 'redirect.test') return Response.redirect('https://unexpected.test/', 307);
    if (url.pathname === '/verify') return Response.json({ isValid: true, payer: tx.header.sender });
    if (url.pathname === '/settle') return Response.json({ success: true, network: fields.network,
      payer: tx.header.sender, transaction });
    if (url.pathname.endsWith(transaction)) return Response.json({ status: 'finalized', outcome: 'success',
      transactionHash: transaction, sender: tx.header.sender, to: fields.pay_to, amount: fields.amount,
      sponsor: { sponsor: fields.fee_payer } }); // Exercise history fallback under workerd.
    if (url.pathname.startsWith('/v1/accTransactions/')) return Response.json({ transactions: [{ id: 1,
      transactionHash: transaction, details: { type: 'transferWithMemo', memo: tx.payload.memo.slice(4) } }] });
    throw new Error('Unexpected outbound request');
  },
  async test(_, env) {
    const stub = env.ROBOT_BOOKING.getByName(quote.robot_id);
    await stub.transition('poll', { controller_ready: true, ta_state: 'idle' });
    await stub.transition('reserve', { ...quote, fields });
    const pay = extra => handleRobotRoutes(new Request(quote.resource.url, { method: 'POST', headers: {
      'X-Session-Secret': secret, 'payment-signature': encodeBase64Json(signed.payment),
      'x-purchase-commitment': encodeBase64Json(signed.commitment) } }), { ...env, ...extra });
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
