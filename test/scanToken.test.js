const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

describe('saved GitHub token for private repo scans', () => {
  it('is stored encrypted, unlocked with the passphrase, and removable', async () => {
    const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-token-'));
    const saved = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
    process.env.HOME = sandbox;
    process.env.USERPROFILE = sandbox;
    const remote = require('../src/remoteScanner');
    const vault = require('../src/vault');
    const real = { resolve: remote.resolveGitHubToken, readSecret: vault.readSecret, readVault: vault.readVault };
    try {
      const st = require('../src/scanToken');
      const token = 'github_pat_TEST_1234567890';
      const obj = vault.encryptToken(token, 'a long passphrase', { username: 'me', protection: 'passphrase' });
      fs.mkdirSync(path.dirname(st.storePath()), { recursive: true });
      fs.writeFileSync(st.storePath(), JSON.stringify(obj));
      assert.ok(!fs.readFileSync(st.storePath(), 'utf8').includes(token), 'never in plain text');

      remote.resolveGitHubToken = () => null; // no gh / GITHUB_TOKEN
      vault.readVault = () => null; // no login vault
      vault.readSecret = () => 'a long passphrase';
      const r = await st.getScanToken({ interactive: true, ask: false });
      assert.strictEqual(r.token, token);
      assert.strictEqual(r.source, 'saved');

      assert.deepStrictEqual(await st.getScanToken({ interactive: false }), { token: null, source: null }, 'never prompts without a terminal');
      assert.ok(st.removeScanToken());
      assert.ok(!fs.existsSync(st.storePath()));
    } finally {
      remote.resolveGitHubToken = real.resolve;
      vault.readSecret = real.readSecret;
      vault.readVault = real.readVault;
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k]; else process.env[k] = v;
      }
      fs.rmSync(sandbox, { recursive: true, force: true });
    }
  });
});
