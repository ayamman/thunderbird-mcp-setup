# Thunderbird for Claude: setup kit (Windows)

Lets Claude read, search, draft, move and tag mail in Mozilla Thunderbird, with sending and deleting switched off. It also **warns you about phishing emails**.

This kit installs [TKasperczyk/thunderbird-mcp](https://github.com/TKasperczyk/thunderbird-mcp) v0.11.0 (MIT licence). It doesn't contain that software: `setup.cjs` downloads it from the author's GitHub and checks its SHA-256 fingerprint.

## What you need

| Software | Needed? |
|---|---|
| Mozilla Thunderbird | Yes. Tested on 162.0 |
| [Node.js](https://nodejs.org) 18 or newer | Yes. Tested on 24.19.0 |
| Claude desktop app or Claude Code | Yes, at least one |
| Python, C compiler, Go, Git | No |
| `npm install` | No. The bridge uses only what comes with Node.js |

## Set up

Run these in PowerShell (normal, not administrator), in this folder.

1. See what would change, without changing anything:
   ```powershell
   node setup.cjs --dry-run
   ```
2. Do it:
   ```powershell
   node setup.cjs
   ```
3. **Install the add-on.** In Thunderbird: **Add-ons and Themes → Extensions → ⚙ → Install Add-on From File…**, then choose `thunderbird-mcp-v0.11.0.xpi` in `mcp-servers\thunderbird-mcp` in your user folder. Thunderbird warns that the add-on gets full access to Thunderbird and your computer. Only click **Add** if you trust the author.
4. **Turn off its updates.** Click **Thunderbird MCP → Details → Allow automatic updates → Off**.
5. **Set the limits before using it.** Under **Options → Tool Access**, tick only the tools below, then click **Save**. Keep **Block skipReview** on.
6. Quit Claude from its system tray icon, then open it again.
7. Check it, with Thunderbird open:
   ```powershell
   node check.cjs
   ```

### Tools to leave on (18)

`listAccounts` `listFolders` `getAccountAccess` `searchMessages` `getMessage` `getMessages` `getMessageHeaders` `batchGetMessageHeaders` `searchByThread` `searchAttachments` `getRecentMessages` `refreshFolder` `displayMessage` `updateMessage` `createFolder` `saveDraft` `updateDraft` `replyToMessage`

`scanForPhishing` comes from this kit, so it isn't in Thunderbird's list.

## Phishing warnings

`phish-guard.cjs` checks mail and explains the danger in plain language. **It only warns. It never deletes or moves anything.** It never opens an attachment either: it looks only at the name, type and size.

- **Reading an email:** the warning appears above the email, and attachments from an email marked ⛔ are not saved.
- **Checking the inbox:** ask Claude, "Scan my inbox for phishing."

| Sign | Why it matters |
|---|---|
| **Small `.zip` or `.rar` file** (under 50 KB) | A packed file is like a closed box: you can't see inside. Real drawings and photos are usually much bigger. A tiny one often holds only a small program that downloads a virus. |
| `.exe`, `.js`, `.iso`, `.lnk` and similar | These can run a program on your computer. |
| `Invoice.pdf.exe` | A program pretending to be a document. |
| **Luring words** | Fake orders, "your password will expire", new bank details, prizes, stuck parcels, "act now". Also in Malay ("akaun anda digantung") and Chinese ("账户已冻结"). |
| Sender doesn't match | The name, reply address or signature belongs to a different company. |
| Hidden recipient list | Usually sent to many strangers. |

- **⛔ Dangerous:** a file that can run a program, or several signs together.
- **⚠ Be careful:** some signs. A real supplier can trigger this, so phone them to check.

**It can miss things, and it can be wrong.** It looks for luring words in English, Malay and Chinese (simplified and traditional), but scammers change their wording. No warning doesn't mean an email is safe. Keep your antivirus on.

**Already installed an earlier version?** Download this kit again and run `node setup.cjs`, then restart Claude. This switches Claude to the version with warnings.

## Where it works

- **Claude desktop app:** Chat, including chats inside Projects, and Code.
- **Not** claude.ai in a browser or the phone app. It connects to Thunderbird on this computer only.
- Thunderbird must be open.

## Limits to know about

- `updateMessage` moves and tags mail, but it can also move mail to Trash. That can't be switched off separately.
- `replyToMessage` opens a reply window. You review it and press Send yourself.
- The tool limits control what Claude can call, not what the add-on itself could do.
- Mail that Claude reads is sent to Claude for processing.
- Phishing warnings appear when Claude opens one email (`getMessage`) or scans. Search results and `getMessages` don't show them.

## Remove

1. Thunderbird: **Extensions → Thunderbird MCP → … → Remove**.
2. Claude Code: `claude mcp remove thunderbird-mail -s user`
3. Claude desktop app: **Settings → Developer → Edit Config**, delete the `thunderbird-mail` entry, then restart Claude.
4. Delete the `mcp-servers\thunderbird-mcp` folder.

## Licence

This kit's scripts are under the [MIT licence](LICENSE). thunderbird-mcp is a separate project by Tomasz Kasperczyk, under its own MIT licence. This kit is not affiliated with that project, Mozilla or Anthropic.
