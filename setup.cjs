#!/usr/bin/env node
// Sets up TKasperczyk/thunderbird-mcp for Claude on Windows.
//   node setup.cjs --dry-run    show what would change, change nothing
//   node setup.cjs              do it
// Options: --dest <folder>  --desktop-config <file>  --no-claude-code  --no-desktop
'use strict';
const fs = require('fs'), os = require('os'), path = require('path'), crypto = require('crypto');
const { spawnSync } = require('child_process');

const VERSION = 'v0.11.0';
const NAME = 'thunderbird-mail';
const REPO = 'TKasperczyk/thunderbird-mcp';
const XPI = `thunderbird-mcp-${VERSION}.xpi`;
const FILES = [
  { name: XPI, url: `https://github.com/${REPO}/releases/download/${VERSION}/${XPI}`,
    sha256: '5a0d3798bd811096dbba959beaae18f738d916c5a4a5c73e36fa754c9a13629a' },
  { name: 'mcp-bridge.cjs', url: `https://raw.githubusercontent.com/${REPO}/${VERSION}/mcp-bridge.cjs`,
    sha256: '19d099d0cb99c85e4f0579e1c01cfceb9a193f6cb7fbf2ebdad9de9cbd1b7256' },
];

const argv = process.argv.slice(2);
const known = ['--dry-run', '--no-claude-code', '--no-desktop', '--dest', '--desktop-config'];
const opt = {};
for (let i = 0; i < argv.length; i++) {
  if (!known.includes(argv[i])) fail(`Unknown option: ${argv[i]}`);
  if (['--dest', '--desktop-config'].includes(argv[i])) {
    if (!argv[i + 1] || argv[i + 1].startsWith('--')) fail(`${argv[i]} needs a value`);
    opt[argv[i]] = argv[++i];
  } else opt[argv[i]] = true;
}
const dry = !!opt['--dry-run'];
const dest = path.resolve(opt['--dest'] || path.join(os.homedir(), 'mcp-servers', 'thunderbird-mcp'));
const bridge = path.join(dest, 'mcp-bridge.cjs');
const GUARD = 'phish-guard.cjs';
const guard = path.join(dest, GUARD);

function fail(m) { console.error(`STOP  ${m}`); process.exit(1); }
const ok = m => console.log(`OK    ${m}`);
const act = m => console.log(`${dry ? 'WOULD' : 'DONE '} ${m}`);
const note = m => console.log(`NOTE  ${m}`);
const sha = b => crypto.createHash('sha256').update(b).digest('hex');

function checkRequirements() {
  if (process.platform !== 'win32') fail('This script supports Windows only.');
  if (Number(process.versions.node.split('.')[0]) < 18) fail(`Node.js 18 or newer is needed; this is ${process.version}.`);
  ok(`Node.js ${process.version}`);
  const tb = [process.env.ProgramFiles, process.env['ProgramFiles(x86)']].filter(Boolean)
    .map(p => path.join(p, 'Mozilla Thunderbird', 'thunderbird.exe')).find(p => fs.existsSync(p));
  tb ? ok(`Thunderbird: ${tb}`) : note('Thunderbird not found in Program Files. Install it before using the connector.');
}

async function getFiles() {
  for (const f of FILES) {
    const target = path.join(dest, f.name);
    if (fs.existsSync(target)) {
      if (sha(fs.readFileSync(target)) === f.sha256) { ok(`${f.name} already in place, fingerprint matches`); continue; }
      fail(`${target} exists but is a different version. Move it away, then run again.`);
    }
    const res = await fetch(f.url);
    if (!res.ok) fail(`Download failed (${res.status}): ${f.url}`);
    const buf = Buffer.from(await res.arrayBuffer());
    if (sha(buf) !== f.sha256) fail(`Fingerprint mismatch for ${f.name}. Nothing was saved.`);
    if (!dry) { fs.mkdirSync(dest, { recursive: true }); fs.writeFileSync(target, buf); }
    act(`save ${f.name} to ${dest} (download verified)`);
  }
}

function copyGuard() {
  const source = path.join(__dirname, GUARD);
  if (!fs.existsSync(source)) fail(`${GUARD} is missing from this folder. Download the whole kit again.`);
  const buf = fs.readFileSync(source);
  if (fs.existsSync(guard) && sha(fs.readFileSync(guard)) === sha(buf)) return ok(`${GUARD} already in place`);
  if (!dry) { fs.mkdirSync(dest, { recursive: true }); fs.writeFileSync(guard, buf); }
  act(`save ${GUARD} to ${dest} (phishing warnings)`);
}

// Entries made by the first version of this kit start the bridge directly, without phishing warnings.
const samePath = (a, b) => path.resolve(String(a)).toLowerCase() === path.resolve(b).toLowerCase();
const startsWith = (e, file) => e?.args?.length === 1 && samePath(e.args[0], file);

function claudeCode() {
  if (opt['--no-claude-code']) return note('Claude Code: skipped');
  let cur;
  try { cur = JSON.parse(fs.readFileSync(path.join(os.homedir(), '.claude.json'), 'utf8')).mcpServers?.[NAME]; } catch {}
  if (startsWith(cur, guard)) return ok(`Claude Code already has ${NAME}`);
  if (cur && !startsWith(cur, bridge)) return note(`Claude Code: ${NAME} has other settings. Nothing changed there, so phishing warnings may be off.`);
  const args = ['mcp', 'add', '--scope', 'user', NAME, '--', 'node', guard.replace(/\\/g, '/')];
  if (!dry) {
    if (cur) spawnSync('claude', ['mcp', 'remove', NAME, '--scope', 'user'], { stdio: 'inherit' });
    const r = spawnSync('claude', args, { stdio: 'inherit' });
    if (r.error || r.status !== 0) return note(`Claude Code: could not register. If you use it, run: claude ${args.join(' ')}`);
  }
  act(`register ${NAME} in Claude Code (all projects)`);
}

function findDesktopConfig() {
  if (opt['--desktop-config']) return path.resolve(opt['--desktop-config']);
  const out = [], add = f => { if (fs.existsSync(f)) out.push(f); };
  const base = path.join(process.env.LOCALAPPDATA || '', 'Claude-Data');
  if (fs.existsSync(base)) for (const d of fs.readdirSync(base)) add(path.join(base, d, 'claude_desktop_config.json'));
  add(path.join(process.env.APPDATA || '', 'Claude', 'claude_desktop_config.json'));
  return out.sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs)[0];
}

function desktop() {
  if (opt['--no-desktop']) return note('Claude desktop app: skipped');
  const file = findDesktopConfig();
  if (!file || !fs.existsSync(file)) return note('Claude desktop config not found. In the app: Settings > Developer > Edit Config, then run again.');
  const raw = fs.readFileSync(file, 'utf8');
  let cfg;
  try { cfg = JSON.parse(raw.replace(/^\uFEFF/, '')); } catch { fail(`${file} is not valid JSON. Nothing changed.`); }
  const want = { command: process.execPath, args: [guard] };
  const have = cfg.mcpServers?.[NAME];
  if (JSON.stringify(have) === JSON.stringify(want)) return ok(`Claude desktop app already has ${NAME}`);
  if (have && !startsWith(have, bridge)) fail(`${NAME} is already in ${file} with other settings. Nothing changed there.`);
  cfg.mcpServers = { ...cfg.mcpServers, [NAME]: want };
  if (!dry) {
    fs.copyFileSync(file, `${file}.before-${NAME}.bak`);
    fs.writeFileSync(`${file}.tmp`, JSON.stringify(cfg, null, 2) + '\n');
    fs.renameSync(`${file}.tmp`, file);
  }
  act(`add ${NAME} to the Claude desktop app: ${file}`);
}

(async () => {
  console.log(dry ? 'DRY RUN: nothing will be changed.\n' : 'Setting up Thunderbird for Claude.\n');
  checkRequirements();
  await getFiles();
  copyGuard();
  claudeCode();
  desktop();
  console.log(`\nNext, by hand (see README.md):
 1. In Thunderbird, install ${path.join(dest, XPI)} and set the tool limits.
 2. Quit Claude from its system tray icon and open it again.
 3. Run: node check.cjs`);
})().catch(e => fail(e.message));
