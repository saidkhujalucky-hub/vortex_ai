# VORTEX × OpenUltron — integration audit

Audit date: 2026-12-23  
Reviewed OpenUltron commit: `0f4358cbd45b0857208e3ddf95a7fa56d31f157e`  
VORTEX target: `main` (this audit is on a separate feature branch)

## Executive decision

**Do not copy OpenUltron wholesale into VORTEX.** Reuse selected UI/voice/screen-capture concepts and build a narrowly scoped local desktop agent. Keep computer-control execution on the user's own Windows device. The Cloudflare Worker must never execute desktop commands.

## Findings in OpenUltron

### Static-analysis reports

- Semgrep scanned 973 files and reported 41 findings: 7 ERROR and 34 WARNING.
- The 7 ERROR findings include use of the standard XML parser in connector/import paths, shell-enabled subprocess calls, and two NaN/type-cast findings in authentication middleware. Some warnings concern dynamic `urllib`, `eval`/`exec`, and potentially sensitive log messages. Each needs a code-path review; a scanner result alone is not proof of exploitability.
- Rust advisories report **one unsoundness error**: `tao 0.37.1` (RUSTSEC-2026-0717), with the advisory recommending `tao >= 0.37.2`. The report also contains 10 informational warnings about unmaintained/unsound dependencies.
- The repository's `SECURITY-ASSESSMENT.md` says all subprocess calls use list arguments and no `shell=True`, but the current source in `src/ultron/tools/shell_exec.py` and `src/ultron/security/subprocess_sandbox.py` contains `shell=True`. The calls are marked as confirmation-gated, but this discrepancy must be reconciled before adopting the code.
- The shell tool declares `requires_confirmation=True` and `code:execute`, which is a useful permission pattern. It is not, by itself, a strong OS sandbox.

### Compatibility

- OpenUltron requires Python `>=3.11,<3.14`; Python 3.15 is outside its declared support.
- The desktop shell is Tauri 2 with a Python backend. The user's current laptop has 8 GB system RAM, so large local language/vision models should not be assumed to run acceptably.
- Preserve the upstream Apache-2.0 license and NOTICE when reusing code. Re-check exact license obligations for any copied files.

## Findings in the current VORTEX repository

### Blockers before real users

1. `app.js` stores the account password directly in browser `localStorage` as part of `vortex-account`. The current account form is a local demo, not secure server authentication.
2. `cloudflare-worker.js` accepts a caller-supplied `userId` for `/history` and does not authenticate that caller. Chat history is therefore not protected by a verified account session.
3. The worker reflects the incoming Origin in CORS responses rather than enforcing a strict allowlist.
4. `README.md` describes npm scripts, but the inspected default branch did not contain a `package.json`; the documented build flow needs verification.
5. `app.js` points to `vortex-ai-api.saidkhujalucky.workers.dev`, while `wrangler.toml` names the Worker `vortex-ai`. Verify the deployed route and source before release.

Do not migrate any existing D1 data or replace the current database while fixing these issues.

## Proposed integration architecture

- **VORTEX web app:** chat, account/session UI, conversation history, explicit screen-share/voice controls.
- **Cloudflare Worker + existing D1:** authenticated user sessions, chat API, model-provider proxy, device pairing metadata. Keep API keys server-side.
- **VORTEX Windows desktop app:** Tauri shell plus a local, least-privilege agent service. Pair it with the signed-in VORTEX account using a one-time code.
- **Local action broker:** expose a small allowlist of typed actions (for example, open an approved app, capture a user-requested screenshot, or read a user-selected file). Ask for confirmation before consequential actions. Do not expose arbitrary shell, `eval`, or `exec` as a model tool.
- **Voice:** microphone access only after a visible user action; show listening state; allow immediate stop. Speech recognition and TTS should be optional modules.
- **Screen understanding:** capture only after the user explicitly starts sharing; send only the selected frame needed for the current request; show when transmission is active.

## Next implementation order

1. Repair VORTEX authentication and protect all history/chat endpoints.
2. Confirm the deployed Worker source and API hostname; keep the existing D1 database intact.
3. Add a desktop-app skeleton and secure device pairing.
4. Port voice and screen understanding in separate, testable modules.
5. Add only reviewed local actions, with per-action permissions and tests.
6. Build and test a Windows installer on a supported Windows environment.

## Source files reviewed

- OpenUltron: [shell_exec.py](https://github.com/saidkhujalucky-hub/OpenUltron-main/blob/main/src/ultron/tools/shell_exec.py)
- OpenUltron: [subprocess_sandbox.py](https://github.com/saidkhujalucky-hub/OpenUltron-main/blob/main/src/ultron/security/subprocess_sandbox.py)
- OpenUltron: [auth_middleware.py](https://github.com/saidkhujalucky-hub/OpenUltron-main/blob/main/src/ultron/server/auth_middleware.py)
- OpenUltron: [SECURITY-ASSESSMENT.md](https://github.com/saidkhujalucky-hub/OpenUltron-main/blob/main/SECURITY-ASSESSMENT.md)
- VORTEX: [app.js](https://github.com/saidkhujalucky-hub/vortex_ai/blob/main/app.js)
- VORTEX: [cloudflare-worker.js](https://github.com/saidkhujalucky-hub/vortex_ai/blob/main/cloudflare-worker.js)
- VORTEX: [schema.sql](https://github.com/saidkhujalucky-hub/vortex_ai/blob/main/schema.sql)
- VORTEX: [wrangler.toml](https://github.com/saidkhujalucky-hub/vortex_ai/blob/main/wrangler.toml)
