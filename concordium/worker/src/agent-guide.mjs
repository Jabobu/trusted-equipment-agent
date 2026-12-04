import { AGENT_GUIDE_TEMPLATE } from './assets.mjs';

export function agentGuide(origin, priceMicroCcd, payTo, feePayer, badgeTokenAddress, operatorHosted) {
  const priceCcd = (Number(priceMicroCcd) / 1e6).toLocaleString('en-US', { maximumFractionDigits: 6 });
  const values = { origin, priceMicroCcd, payTo, feePayer, badgeTokenAddress, priceCcd,
    sponsorHost: operatorHosted ? 'an operator-hosted testnet sponsor account' : 'the configured testnet facilitator account' };
  const md = AGENT_GUIDE_TEMPLATE.replace(/{{(\w+)}}/g, (_, key) => values[key]);
  return new Response(md, {
    status: 200,
    headers: {
      'content-type': 'text/markdown; charset=utf-8',
      'cache-control': 'public, max-age=300',
    },
  });
}
