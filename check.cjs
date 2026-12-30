#!/usr/bin/env node
// Checks the connection to Thunderbird and the tool limits. Prints counts only, never email content.
'use strict';
const { spawn } = require('child_process');
const os = require('os'), path = require('path'), fs = require('fs');
const bridge = process.argv[2] || path.join(os.homedir(), 'mcp-servers', 'thunderbird-mcp', 'phish-guard.cjs');
const ALLOWED = ['listAccounts', 'listFolders', 'getAccountAccess', 'searchMessages', 'getMessage', 'getMessages',
  'getMessageHeaders', 'batchGetMessageHeaders', 'searchByThread', 'searchAttachments', 'getRecentMessages',
  'refreshFolder', 'displayMessage', 'updateMessage', 'createFolder', 'saveDraft', 'updateDraft', 'replyToMessage', 'scanForPhishing'];
if (!fs.existsSync(bridge)) { console.error(`FAIL  Not found: ${bridge}. Run setup.cjs first.`); process.exit(1); }

const p = spawn(process.execPath, [bridge], { stdio: ['pipe', 'pipe', 'ignore'] });
const wait = new Map(); let buf = '', id = 0, bad = 0;
p.stdout.on('data', d => {
  buf += d; let i;
  while ((i = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, i); buf = buf.slice(i + 1);
    try { const m = JSON.parse(line); wait.get(m.id)?.(m); wait.delete(m.id); } catch {}
  }
});
const call = (method, params = {}) => new Promise((res, rej) => {
  const n = ++id; const t = setTimeout(() => rej(new Error(`${method} timed out`)), 25000);
  wait.set(n, m => { clearTimeout(t); res(m); });
  p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n');
});
const report = (good, m) => { if (!good) bad++; console.log(`${good ? 'PASS ' : 'FAIL '} ${m}`); };

(async () => {
  await call('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'check', version: '1' } });
  p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
  const list = await call('tools/list');
  if (list.error) { report(false, 'Cannot reach Thunderbird. Is it open, with Thunderbird MCP switched on?'); return; }
  const on = list.result.tools.map(t => t.name);
  const extra = on.filter(t => !ALLOWED.includes(t)), missing = ALLOWED.filter(t => !on.includes(t));
  report(true, `Connected to Thunderbird, ${on.length} tools on`);
  report(!extra.length, extra.length ? `Should be OFF: ${extra.join(', ')}` : 'No send, forward, delete, contact, calendar or filter tools on');
  report(on.includes('scanForPhishing'), 'Phishing warnings on');
  if (missing.length) console.log(`NOTE  Off, but expected on: ${missing.join(', ')}`);
  const acc = await call('tools/call', { name: 'listAccounts', arguments: {} });
  let n; try { n = JSON.parse(acc.result.content[0].text).length; } catch {}
  report(!acc.error && !acc.result?.isError && n > 0, `Can read accounts (${n ?? 0})`);
})().catch(e => report(false, e.message)).finally(() => { p.kill(); process.exitCode = bad ? 1 : 0; });
