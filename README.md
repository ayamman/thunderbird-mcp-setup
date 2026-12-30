# Thunderbird for Claude: setup kit (Windows)

Lets Claude read, search, draft, move and tag mail in Mozilla Thunderbird, with sending and deleting switched off.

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

## Where it works

- **Claude desktop app:** Chat, including chats inside Projects, and Code.
- **Not** claude.ai in a browser or the phone app. It connects to Thunderbird on this computer only.
- Thunderbird must be open.

## Limits to know about

- `updateMessage` moves and tags mail, but it can also move mail to Trash. That can't be switched off separately.
- `replyToMessage` opens a reply window. You review it and press Send yourself.
- The tool limits control what Claude can call, not what the add-on itself could do.
- Mail that Claude reads is sent to Claude for processing.

## Remove

1. Thunderbird: **Extensions → Thunderbird MCP → … → Remove**.
2. Claude Code: `claude mcp remove thunderbird-mail -s user`
3. Claude desktop app: **Settings → Developer → Edit Config**, delete the `thunderbird-mail` entry, then restart Claude.
4. Delete the `mcp-servers\thunderbird-mcp` folder.

## Licence

This kit's scripts are under the [MIT licence](LICENSE). thunderbird-mcp is a separate project by Tomasz Kasperczyk, under its own MIT licence. This kit is not affiliated with that project, Mozilla or Anthropic.
