#!/usr/bin/env node
// Tests phish-guard.cjs with made-up emails. Needs no Thunderbird and touches no mail:  node test.cjs
'use strict';
process.env.PHISH_GUARD_NO_AUTOSTART = '1';
const assert = require('assert');
const { analyze, createGuard, parseHeaders } = require('./phish-guard.cjs');
const base = { author: 'Ali <ali@supplier.example>', recipients: 'me@factory.example', subject: 'Hello', body: 'Dear Mei, see you tomorrow.', attachments: [] };
const v = (o, opt) => analyze({ ...base, ...o }, opt).verdict;
const file = (name, size) => ({ attachments: [{ name, size }] });
const fakeRfq = { author: 'Sam <x@sender.example>', recipients: 'undisclosed-recipients:;', subject: 'RFQ for project', body: 'Dear Team,\nKindly quote.\nsam@othercompany.example', ...file('Specs.rar', 14195) };
const tests = {
  'normal email': () => assert.equal(v({}), 'NO_WARNING'),
  'normal PDF quotation': () => assert.equal(v({ subject: 'Quotation for bearing', ...file('Quotation.pdf', 90000) }), 'NO_WARNING'),
  'normal big zip of drawings': () => assert.equal(v(file('drawings.zip', 8e6)), 'NO_WARNING'),
  'tiny zip from one person is a caution, not danger': () => assert.equal(v(file('drawings.zip', 9000)), 'SUSPICIOUS'),
  'fake RFQ with tiny rar': () => assert.equal(v(fakeRfq), 'DANGER'),
  'fake RFQ with bigger rar': () => assert.equal(v({ ...fakeRfq, body: 'Dear Vendor,\nrevise your offer', ...file('Specs.rar', 1.5e6) }), 'DANGER'),
  'program file': () => assert.equal(v(file('update.exe', 5e5)), 'DANGER'),
  'program dressed as PDF': () => assert.equal(v(file('Invoice.pdf.exe', 5e5)), 'DANGER'),
  'hidden right-to-left name': () => assert.equal(v(file('Invoice\u202efdp.zip', 5e5)), 'DANGER'),
  'password lure from false name': () => assert.equal(v({ author: 'Microsoft Support <a@random.example>', body: 'Your password will expire. Verify your account immediately.' }), 'DANGER'),
  'changed bank details': () => assert.equal(v({ body: 'Please note our new bank account details.' }), 'SUSPICIOUS'),
  'newsletter with tracking link': () => assert.equal(v({ body: '<a href="https://click.track.example/1">www.shop.example</a>' }), 'NO_WARNING'),
  'folded headers': () => assert.deepEqual(parseHeaders('Reply-To: a\r\n <b@c.example>\r\nX: 1\r\n\r\nReply-To: no')['reply-to'], ['a <b@c.example>']),
  'reason explains small packed file': () => assert.match(analyze({ ...base, ...fakeRfq }).signals.map(s => s.why).join(), /only 14 KB/),
};
function fake() {
  const calls = [];
  const reply = (id, o) => ({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(o) }] } });
  const handle = async line => {
    const m = JSON.parse(line);
    if (m.method === 'tools/list') return { jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'getMessage' }] } };
    const { name, arguments: a } = m.params; calls.push({ name, a });
    if (name === 'getRecentMessages') return reply(m.id, { messages: [{ id: 'bad', folderPath: 'f' }, { id: 'good', folderPath: 'f' }], hasMore: false });
    if (name === 'getMessageHeaders') return reply(m.id, { size: 100 });
    if (a.rawSource) return reply(m.id, { rawSource: 'X: 1\r\n\r\n' });
    return reply(m.id, { ...base, ...(a.messageId === 'bad' ? fakeRfq : {}) });
  };
  return { calls, guard: createGuard({ handle }) };
}
const ask = (g, name, args) => g(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }));
Object.assign(tests, {
  'tool is listed': async () => { const r = await fake().guard('{"jsonrpc":"2.0","id":1,"method":"tools/list"}'); assert.deepEqual(r.result.tools.map(t => t.name), ['getMessage', 'scanForPhishing']); },
  'scan flags only the bad one and only reads': async () => {
    const f = fake(), r = JSON.parse((await ask(f.guard, 'scanForPhishing', {})).result.content[0].text);
    assert.equal(r.checked, 2); assert.equal(r.danger, 1); assert.equal(r.flagged[0].messageId, 'bad');
    assert.ok(f.calls.every(c => /^get/.test(c.name) && !c.a.saveAttachments), 'must never change mail');
  },
  'getMessage warns and does not save a dangerous file': async () => {
    const f = fake(), r = await ask(f.guard, 'getMessage', { messageId: 'bad', folderPath: 'f', saveAttachments: true });
    assert.match(r.result.content[0].text, /PHISHING WARNING[\s\S]*NOT saved/); assert.ok(f.calls.every(c => !c.a.saveAttachments));
  },
  'getMessage leaves normal mail alone': async () => { const r = await ask(fake().guard, 'getMessage', { messageId: 'good', folderPath: 'f' }); assert.equal(r.result.content.length, 1); },
});
(async () => {
  let bad = 0;
  for (const [n, t] of Object.entries(tests)) try { await t(); console.log(`PASS  ${n}`); } catch (e) { bad++; console.log(`FAIL  ${n}: ${e.message}`); }
  process.exitCode = bad ? 1 : 0;
})();
