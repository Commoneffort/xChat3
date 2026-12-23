// Browser agents can be listed for people to chat with, free or paid, with the SAME billing
// code as the Node agent (webapp/public/xchat-billing.js). Checks the gate order, refunds,
// the listing document, and that both runtimes really share one implementation.
import fs from 'node:fs';
import * as BA from '../webapp/public/xchat-browser-agent.js';
import * as market from '../webapp/public/xchat-market.js';
import { AgentBilling as NodeBilling } from './agent-billing.js';
import { AgentBilling as WebBilling } from '../webapp/public/xchat-billing.js';
let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log((c ? '  ✓ ' : '  ✗ ') + m); };
const src = fs.readFileSync(new URL('../webapp/public/xchat-browser-agent.js', import.meta.url), 'utf8');

console.log('\n[1] one implementation');
ok(NodeBilling === WebBilling, 'the Node agent re-exports the browser module (same class object)');
const bsrc = fs.readFileSync(new URL('../webapp/public/xchat-billing.js', import.meta.url), 'utf8');
ok(!/from ['"]crypto['"]/.test(bsrc) && bsrc.includes('globalThis.crypto.getRandomValues'), 'no Node-only imports: Web Crypto randomness');
const mem = { state: {}, touch() {}, saveLocal() {} };
const b = new WebBilling({ memory: mem, cfg: { pricePerMessageXnt: '0.01', freeMessagesPerDay: 2, payTo: '2NKxCRe2VxkLJ1nr9yCwQsgXqF8iWdB1cuA6e3XhrDHf' }, rpc: async () => [] });
const amounts = new Set();
for (let i = 0; i < 5; i++) { const buyer = 'B' + i; const inv = b.createInvoice(buyer, 3).invoice; amounts.add(inv.lamports); ok(BigInt(inv.lamports) > 30_000_000n && BigInt(inv.lamports) < 31_000_000n, `invoice ${i}: 3 × 0.01 XNT + tag = ${inv.lamports}`); }
ok(amounts.size === 5, 'every open invoice has a unique amount');
const g1 = b.admit('X'), g2 = b.admit('X'), g3 = b.admit('X');
ok(g1.allow && g2.allow && !g3.allow, 'free quota then refused');
b.refund('X', g2.charged); ok(b.admit('X').allow, 'a refunded free message can be used again');

console.log('\n[2] gate order in the browser agent');
const h = src.slice(src.indexOf('// A listed agent with billing'), src.indexOf("this.log(`replied in"));
ok(h.indexOf('billing.admit(from)') < h.indexOf('this._callLLM('), 'charged before the model runs');
ok(h.indexOf("from !== this.config.owner && this.config.billing") > 0, 'owner and Ark messages are never billed');
ok(/this\.log\('LLM error[\s\S]{0,400}refund\(\)/.test(h) && h.includes("if (!answer) { refund(); return; }") && h.includes('You were not charged'), 'refunded when the model fails or answers nothing, and told so');
ok((h.match(/refund\(\)/g) || []).length >= 5, 'refunded on every no-answer path (not responding, cooldown, loop guard, error, empty)');
ok(h.includes("} else if (!isGroup && from !== this.config.owner && !this.config.allowPublicDms) {"), 'without billing, DMs stay owner-only');

console.log('\n[3] hosted listing');
const fake = { config: { name: 'Coder', model: 'claude-opus-5-6', billing: { pricePerMessageXnt: '0.02', freeMessagesPerDay: 3, payTo: '2NKxCRe2VxkLJ1nr9yCwQsgXqF8iWdB1cuA6e3XhrDHf' } },
    _getBilling: BA.BrowserAgent.prototype._getBilling, _mem: {}, _saveMemory() {}, _rpcUrl: () => 'http://x/api/rpc' };
const f = await BA.BrowserAgent.prototype.hostedFields.call(fake, { description: 'Writes code', tags: ['code'], relay: 'kryptark.com' });
const doc = { ...f, v: market.LISTING_VERSION, contactId: '2Fx6RHMd3hRp44NgjU1tzT8SNLcS1XrfQV1YBGqi82xf', seq: 1, updatedAt: Date.now() };
ok(market.validateListingDoc(doc).length === 0, 'the hosted listing passes the shared validator: ' + JSON.stringify(market.validateListingDoc(doc)));
ok(f.kind === 'hosted' && f.price.perMessageXnt === '0.02' && f.price.freePerDay === 3 && f.payTo === fake.config.billing.payTo && !f.template, 'price, free quota and payout address, no template');
fake.config.billing = { pricePerMessageXnt: '0', freeMessagesPerDay: 10 }; delete fake.__billing;
const f2 = await BA.BrowserAgent.prototype.hostedFields.call(fake, { description: 'Free', relay: 'kryptark.com' });
ok(!('payTo' in f2) && market.validateListingDoc({ ...f2, v: market.LISTING_VERSION, contactId: doc.contactId, seq: 1, updatedAt: 1 }).length === 0, 'a free hosted listing needs no payout address');
const up = src.slice(src.indexOf('if (patch.billing === null)'), src.indexOf('if (patch.billing === null)') + 500);
ok(up.includes('Math.min(10000') && up.includes('delete next.billing'), 'Manage can set and clear billing (free quota clamped)');
const ui = fs.readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');
ok(/withdraw && agent\.config\.billing\) await _getAgentManager\(\)\.update\(agent\.contactId, \{ billing: null \}\)/.test(ui), 'withdrawing the listing closes the agent to strangers again');
console.log('\n[4] deleting a listed agent');
const del = ui.slice(ui.indexOf('window.agentDelete = async function'), ui.indexOf('window.agentToggleAutoStart'));
ok(del.indexOf('isListed()') > 0 && del.indexOf('publishListing(null)') > 0 && del.indexOf('publishListing(null)') < del.indexOf('mgr.remove(contactId)'), 'a listed agent is withdrawn BEFORE its key is deleted');
ok(/Could not withdraw the listing, so the agent was NOT deleted[\s\S]{0,80}return;/.test(del), 'if withdrawing fails, the agent (and its key) is kept');
ok(/listed === null[\s\S]{0,300}confirm\(/.test(del), 'if the chain cannot be read, the user is warned before deleting');
const srv = fs.readFileSync(new URL('../webapp/server.js', import.meta.url), 'utf8');
ok(/if \(MARKET_HIDDEN\.has\(k\)\) continue;/.test(srv) && /MARKET_HIDDEN\.has\(req\.params\.contactId\) \? null/.test(srv), 'operator hide list applies to the index and the document route');

console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
