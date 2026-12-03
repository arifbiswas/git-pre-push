const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

describe('scan records are kept for 1 hour', () => {
  it('removes reports, backups and repo quarantine older than 1 hour, keeps newer ones', () => {
    const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-ret-home-'));
    const saved = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
    process.env.HOME = sandbox;
    process.env.USERPROFILE = sandbox;
    try {
      const { cleanupOldRecords, newRecordsSince } = require('../src/retention');
      const reports = path.join(sandbox, '.gitsafty', 'reports');
      const quarantine = path.join(sandbox, '.gitsafty', 'quarantine', 'full-scan-old', 'files');
      const repo = path.join(sandbox, 'repo');
      const repoQ = path.join(repo, '.git', 'gitsafty-quarantine', 'old');
      for (const d of [reports, quarantine, repoQ]) fs.mkdirSync(d, { recursive: true });
      fs.writeFileSync(path.join(reports, 'old.json'), '{}');
      fs.writeFileSync(path.join(reports, 'new.json'), '{}');
      fs.writeFileSync(path.join(quarantine, 'evil.js.quarantined'), 'x', { mode: 0o400 });
      fs.writeFileSync(path.join(repoQ, 'evil.js.quarantined'), 'x', { mode: 0o400 });

      const twoHoursAgo = new Date(Date.now() - 2 * 3600 * 1000);
      for (const p of [path.join(reports, 'old.json'), path.join(sandbox, '.gitsafty', 'quarantine', 'full-scan-old'), path.join(repo, '.git', 'gitsafty-quarantine', 'old')]) {
        fs.utimesSync(p, twoHoursAgo, twoHoursAgo);
      }

      const removed = cleanupOldRecords({ cwd: repo });
      assert.strictEqual(removed.filter(p => p.startsWith(sandbox)).length, 3);
      assert.deepStrictEqual(fs.readdirSync(reports), ['new.json'], 'a record under 1 hour old is kept');
      assert.deepStrictEqual(fs.readdirSync(path.join(sandbox, '.gitsafty', 'quarantine')), []);
      assert.ok(!fs.existsSync(path.join(repo, '.git', 'gitsafty-quarantine')), 'empty repo quarantine folder removed');
      assert.ok(newRecordsSince(Date.now() - 60 * 1000, repo), 'new.json was written just now');
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k]; else process.env[k] = v;
      }
      fs.rmSync(sandbox, { recursive: true, force: true });
    }
  });
});
