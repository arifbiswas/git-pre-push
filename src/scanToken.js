/**
 * GitHub token for scanning PRIVATE repositories.
 *
 * Order:
 *   1. A login this PC already has: GITHUB_TOKEN / GH_TOKEN, `gh auth login`
 *   2. The Safe GitHub login vault (gitsafty vault setup), unlocked for this scan
 *   3. GitSafty's own scan token: ~/.gitsafty/scan-token.json
 *   4. Interactive only: asks for a token once, checks it with GitHub and keeps
 *      it ENCRYPTED in (3): AES-256-GCM, key locked to Touch ID / Windows Hello
 *      when available, otherwise to a passphrase. Never stored in plain text.
 *
 * The decrypted token only lives in memory for the current command.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { colors } = require('./reporter');

const TOKEN_HELP = 'https://github.com/settings/personal-access-tokens/new';

function storePath() {
  return path.join(process.env.HOME || process.env.USERPROFILE || os.homedir(), '.gitsafty', 'scan-token.json');
}

function readStore() {
  try { return JSON.parse(fs.readFileSync(storePath(), 'utf8')); } catch (_) { return null; }
}

function writeStore(obj) {
  fs.mkdirSync(path.dirname(storePath()), { recursive: true, mode: 0o700 });
  fs.writeFileSync(storePath(), JSON.stringify(obj, null, 2), { mode: 0o600 });
  try { fs.chmodSync(storePath(), 0o600); } catch (_) {}
}

/** Decrypts a vault-format object (hardware key or passphrase). Prompts the user. */
function unlock(obj, reason) {
  const vault = require('./vault');
  if (obj.protector) {
    const buf = vault.unlockVault(obj, reason);
    try { return buf.toString('utf8'); } finally { buf.fill(0); }
  }
  for (let attempt = 1; attempt <= 3; attempt++) {
    const pass = vault.readSecret(`🔐 GitSafty passphrase to ${reason}: `);
    if (!pass) return null;
    try {
      const buf = vault.decryptToken(obj, pass);
      try { return buf.toString('utf8'); } finally { buf.fill(0); }
    } catch (_) {
      console.error(`${colors.red}Wrong passphrase (${attempt}/3).${colors.reset}`);
    }
  }
  return null;
}

/** Encrypts the token with the security chip if possible, else a passphrase. */
function protect(token, meta) {
  const vault = require('./vault');
  const { platformProvider } = require('./hwkey');
  const provider = platformProvider();
  if (provider && provider.available().ok) {
    try {
      const { protector, secret } = provider.create();
      let obj;
      try { obj = vault.encryptWithSecret(token, secret, protector, { ...meta, protection: provider.type }); } finally { secret.fill(0); }
      if (unlock(obj, 'confirm saving your GitHub token') === token) return obj;
    } catch (err) {
      console.log(`${colors.dim}Security chip not usable (${err.message}), using a passphrase instead.${colors.reset}`);
    }
  }
  const p1 = vault.readSecret(`Choose a passphrase for the saved token (min ${vault.MIN_PASSPHRASE} chars): `);
  if (!p1 || p1.length < vault.MIN_PASSPHRASE || p1 === token) return null;
  const p2 = vault.readSecret('Repeat passphrase: ');
  if (p1 !== p2) return null;
  return vault.encryptToken(token, p1, { ...meta, protection: 'passphrase' });
}

/** Asks the user for a token, checks it and saves it encrypted. Returns the token or null. */
async function askAndSave() {
  const vault = require('./vault');
  console.log(`\n${colors.bold}Private repos need a GitHub token.${colors.reset}`);
  console.log(`  ${colors.dim}Easiest: run ${colors.reset}${colors.cyan}gh auth login${colors.reset}${colors.dim} once. Or create a token here:${colors.reset} ${colors.cyan}${TOKEN_HELP}${colors.reset}`);
  console.log(`  ${colors.dim}Repository access: All repositories · Permissions: Contents = Read and write (write lets GitSafty remove malware), Metadata = Read.${colors.reset}`);
  console.log(`  ${colors.dim}It is saved only encrypted (Touch ID / Windows Hello or a passphrase) and never leaves this PC except to GitHub.${colors.reset}\n`);
  const token = vault.readSecret('Paste GitHub token (hidden, Enter = skip, public repos only): ');
  if (!token) return null;

  const check = await vault.fetchGitHubUser(token, 'github.com');
  if (!check.ok) {
    console.log(`${colors.red}GitHub rejected this token (HTTP ${check.status}). Scanning public repos only.${colors.reset}\n`);
    return null;
  }
  const obj = protect(token, { username: check.login, createdAt: new Date().toISOString(), tokenExpiresAt: check.expiresAt });
  if (obj) {
    writeStore(obj);
    console.log(`${colors.green}✔ Token for ${check.login} saved encrypted${colors.reset} ${colors.dim}(${storePath()}). Remove it: gitsafty token remove${colors.reset}\n`);
  } else {
    console.log(`${colors.yellow}Token not saved (passphrase too short or did not match). Using it for this scan only.${colors.reset}\n`);
  }
  return token;
}

/**
 * @param {{ interactive?: boolean, ask?: boolean }} [opts] ask: may ask for a NEW token (else only existing ones)
 * @returns {Promise<{ token: string|null, source: string|null }>}
 */
async function getScanToken({ interactive = !!(process.stdin.isTTY && process.stdout.isTTY), ask = true } = {}) {
  const { resolveGitHubToken } = require('./remoteScanner');
  const existing = resolveGitHubToken();
  if (existing) return { token: existing, source: 'login' };

  const vaultObj = require('./vault').readVault();
  if (vaultObj && interactive) {
    const t = unlock(vaultObj, 'use your GitHub login to scan private repos');
    if (t) return { token: t, source: 'vault' };
  }

  const stored = readStore();
  if (stored && interactive) {
    const t = unlock(stored, 'use your saved GitHub token to scan private repos');
    if (t) return { token: t, source: 'saved' };
  }

  if (!interactive || !ask || stored) return { token: null, source: null };
  const t = await askAndSave();
  return { token: t, source: t ? 'new' : null };
}

/** Deletes the saved scan token (overwritten first). */
function removeScanToken() {
  const p = storePath();
  if (!fs.existsSync(p)) return false;
  try { fs.writeFileSync(p, crypto.randomBytes(fs.statSync(p).size)); } catch (_) {}
  fs.unlinkSync(p);
  return true;
}

function scanTokenStatus() {
  const s = readStore();
  return s ? { saved: true, username: s.meta && s.meta.username, protection: s.protector ? s.protector.type : 'passphrase', expiresAt: s.meta && s.meta.tokenExpiresAt, path: storePath() } : { saved: false, path: storePath() };
}

module.exports = { getScanToken, removeScanToken, scanTokenStatus, storePath };
