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
  'Malay: account lure from false name': () => assert.equal(v({ author: 'Maybank <a@random.example>', subject: 'Notis akhir', body: 'Pelanggan yang dihormati,\nAkaun anda telah digantung. Sila sahkan kata laluan anda dengan segera.' }), 'DANGER'),
  'Malay: fake RFQ with tiny rar': () => assert.equal(v({ recipients: 'undisclosed-recipients:;', body: 'Tuan/Puan,\nSila berikan sebut harga terbaik.', ...file('Spesifikasi.rar', 14000) }), 'DANGER'),
  'Chinese simplified: account lure': () => assert.equal(v({ author: 'Microsoft <a@random.example>', body: '尊敬的用户\n您的邮箱密码即将过期，请立即验证您的账户。' }), 'DANGER'),
  'Chinese traditional: fake RFQ with tiny zip': () => assert.equal(v({ body: '尊敬的供應商\n附件為詢價單，請盡快報價。', ...file('詢價單.zip', 12000) }), 'DANGER'),
  'each Malay and Chinese lure is found': () => {
    const found = body => analyze({ ...base, body }).signals.map(s => s.id);
    for (const [id, ...bodies] of [
      ['asks-you-to-quote', 'Permintaan sebut harga projek', '请尽快报价', '請提供報價'],
      ['login-lure', 'Sila kemas kini akaun anda', '您的账号已被冻结', '請驗證您的帳戶'],
      ['bank-change', 'Nombor akaun kami telah ditukar', '我们的银行账户已更改', '請使用新的銀行帳戶'],
      ['prize-or-money', 'Tahniah, anda telah memenangi hadiah', '恭喜您中奖了', '請領取您的獎金'],
      ['parcel-lure', 'Bungkusan anda ditahan', '您的包裹无法派送', '您的包裹滯留，需補繳關稅'],
      ['archive-password', 'Kata laluan untuk fail: 1234', '解压密码：1234', '附件密碼 1234'],
      ['pressure', 'Bayar dalam masa 24 jam', '最后通知', '緊急'],
      ['generic-greeting', 'Tuan/Puan,', '尊敬的客户：', '親愛的用戶，'],
    ]) for (const b of bodies) assert.ok(found(b).includes(id), `${id}: ${b}`);
  },
  'normal Malay and Chinese business mail': () => {
    for (const o of [
      { subject: 'Sebut harga bearing', body: 'Tuan/Puan,\nBersama ini dilampirkan sebut harga kami untuk rujukan.', ...file('Sebut harga.pdf', 90000) },
      { body: 'Salam, mesin sudah siap dibaiki. Penghantaran hari Isnin.' },
      { subject: '报价单', body: '您好，附上贵司要的轴承报价，请查收。', ...file('报价单.pdf', 90000) },
      { body: '您好，機器已經修好，下週一送貨。圖紙在附件。', ...file('圖紙.zip', 8e6) },
      { body: '尊敬的客户：发票已逾期，请尽快安排付款。' },
    ]) assert.equal(v(o), 'NO_WARNING', o.body);
  },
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
