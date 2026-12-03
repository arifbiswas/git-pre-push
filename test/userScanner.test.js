const { describe, it } = require('node:test');
const assert = require('node:assert');
const { nextBatchSize, parseUser, BATCH_STEPS, scanGitHubUser } = require('../src/userScanner');

describe('GitHub user scan batching', () => {
  it('steps down 10 -> 5 -> 3 -> 2 -> 1 -> stop while batches are clean', () => {
    const sizes = [];
    for (let s = 0; s !== null; s = nextBatchSize(s, false)) sizes.push(BATCH_STEPS[s]);
    assert.deepStrictEqual(sizes, [10, 5, 3, 2, 1]);
  });

  it('goes back to a batch of 10 when malware is found', () => {
    assert.strictEqual(BATCH_STEPS[nextBatchSize(3, true)], 10);
    assert.strictEqual(BATCH_STEPS[nextBatchSize(4, true)], 10);
  });

  it('parses usernames and profile links', () => {
    assert.strictEqual(parseUser('@octocat'), 'octocat');
    assert.strictEqual(parseUser('https://github.com/octocat'), 'octocat');
    assert.strictEqual(parseUser('bad name!'), null);
  });
});

const { fixRemoteRepo } = require('../src/remoteFixer');
const { detectMalware } = require('../src/rules/malware');

// Inert stand-in; the marker is built at runtime so this file never matches itself.
const LOADER = 'glo' + "bal['!']='9-5756';var _$_1e42=(function(l,e){var h=l.length;var g=[];" +
  "for(var j=0;j< h;j++){g[j]= l.charAt(j)};var x=String.fromCharCode(127);var k='\\x25';" +
  "return g.join('').split(k).join(x).split(x)})('abc',1);global[_$_1e42[0]]= require;" +
  '(function(){var a="' + 'x'.repeat(300) + '";})()';
const CLEAN = 'module.exports = { content: [] };';

function mockGitHub({ push }) {
  const calls = [];
  global.fetch = async (url, opts = {}) => {
    const method = opts.method || 'GET';
    const body = opts.body ? JSON.parse(opts.body) : null;
    calls.push({ method, url, body });
    let data = {};
    if (method === 'GET' && /\/repos\/o\/r$/.test(url)) data = { permissions: { push } };
    else if (method === 'GET') data = { encoding: 'base64', sha: 'abc', content: Buffer.from(CLEAN + ' '.repeat(500) + LOADER + '\n').toString('base64') };
    return { ok: true, status: 200, json: async () => data };
  };
  return calls;
}

describe('Remote malware fix', () => {
  const realFetch = global.fetch;

  it('strips the loader on GitHub when the login can push', async () => {
    const calls = mockGitHub({ push: true });
    const res = await fixRemoteRepo('o/r', 'main', ['tailwind.config.js'], 'tok');
    global.fetch = realFetch;
    assert.strictEqual(res.status, 'fixed');
    assert.strictEqual(res.files[0].action, 'repaired');
    const put = calls.find(c => c.method === 'PUT');
    const fixed = Buffer.from(put.body.content, 'base64');
    assert.strictEqual(put.body.sha, 'abc');
    assert.strictEqual(put.body.branch, 'main');
    assert.ok(fixed.toString().startsWith(CLEAN));
    assert.strictEqual(detectMalware('tailwind.config.js', fixed).length, 0);
  });

  it('changes nothing and reports when there is no write permission', async () => {
    const calls = mockGitHub({ push: false });
    const res = await fixRemoteRepo('o/r', 'main', ['tailwind.config.js'], 'tok');
    global.fetch = realFetch;
    assert.strictEqual(res.status, 'no-permission');
    assert.ok(!calls.some(c => c.method !== 'GET'));
  });

  it('asks for a login when there is no token', async () => {
    const res = await fixRemoteRepo('o/r', 'main', ['a.js'], null);
    assert.strictEqual(res.status, 'no-login');
  });
});

describe('GitHub user scan modes', () => {
  const realFetch = global.fetch;
  const run = async (all) => {
    global.fetch = async (url) => {
      const path = url.replace('https://api.github.com', '');
      const data = /^\/users\/u\/repos/.test(path)
        ? Array.from({ length: 30 }, (_, i) => ({ full_name: `u/r${i}`, default_branch: 'main', size: 1, pushed_at: new Date(2026, 0, 30 - i).toISOString() }))
        : /^\/user\/repos/.test(path) ? []
          : path === '/user' ? { login: 'someone-else' }
            : path === '/users/u' ? { type: 'User' }
              : { tree: [] };
      return { ok: true, status: 200, json: async () => data };
    };
    try {
      return await scanGitHubUser('u', { token: 't', all });
    } finally {
      global.fetch = realFetch;
    }
  };

  it('smart mode stops after clean batches of 10, 5, 3, 2, 1', async () => {
    const r = await run(false);
    assert.strictEqual(r.scanned, 21);
    assert.strictEqual(r.skipped, 9);
  });

  it('all mode scans every repo', async () => {
    const r = await run(true);
    assert.strictEqual(r.scanned, 30);
    assert.strictEqual(r.skipped, 0);
  });
});

describe('GitHub user scan: private repos', () => {
  const realFetch = global.fetch;
  const fake = (routes) => {
    global.fetch = async (url) => {
      const path = url.replace('https://api.github.com', '').replace(/[?&]per_page=.*$/, '');
      const key = Object.keys(routes).find(k => path.startsWith(k));
      if (!key) return { ok: false, status: 404, json: async () => ({}) };
      return { ok: true, status: 200, json: async () => routes[key] };
    };
  };
  const repo = (name, priv, day) => ({ full_name: name, owner: { login: name.split('/')[0] }, private: priv, size: 1, pushed_at: new Date(2026, 0, day).toISOString() });

  it('your own account: lists private repos too, newest first', async () => {
    const { listUserRepos } = require('../src/userScanner');
    fake({ '/user/repos': [repo('me/old', false, 1), repo('me/secret', true, 9)], '/user': { login: 'Me' } });
    try {
      const r = await listUserRepos('me', 't');
      assert.deepStrictEqual(r.repos.map(x => x.full_name), ['me/secret', 'me/old']);
      assert.strictEqual(r.privateCount, 1);
      assert.ok(r.canSeePrivate);
    } finally { global.fetch = realFetch; }
  });

  it('an organization: lists all repos the login can see', async () => {
    const { listUserRepos } = require('../src/userScanner');
    fake({ '/orgs/acme/repos': [repo('acme/app', true, 5), repo('acme/site', false, 3)], '/users/acme': { type: 'Organization' }, '/user': { login: 'me' } });
    try {
      const r = await listUserRepos('acme', 't');
      assert.strictEqual(r.repos.length, 2);
      assert.strictEqual(r.privateCount, 1);
    } finally { global.fetch = realFetch; }
  });

  it('another user: public repos plus private ones you were invited to', async () => {
    const { listUserRepos } = require('../src/userScanner');
    fake({
      '/users/bob/repos': [repo('bob/pub', false, 2)],
      '/user/repos': [repo('bob/shared', true, 4), repo('carol/other', true, 6)],
      '/users/bob': { type: 'User' },
      '/user': { login: 'me' }
    });
    try {
      const r = await listUserRepos('bob', 't');
      assert.deepStrictEqual(r.repos.map(x => x.full_name), ['bob/shared', 'bob/pub']);
    } finally { global.fetch = realFetch; }
  });
});

describe('GitHub user scan: everything at once', () => {
  const realFetch = global.fetch;
  it('all: scans every repo, public and private, 4 in parallel, no early stop', async () => {
    let running = 0;
    let maxRunning = 0;
    global.fetch = async (url) => {
      const path = url.replace('https://api.github.com', '');
      if (path === '/user') return { ok: true, status: 200, json: async () => ({ login: 'me' }) };
      if (path.startsWith('/user/repos')) {
        const list = Array.from({ length: 20 }, (_, i) => ({ full_name: `me/r${i}`, owner: { login: 'me' }, default_branch: 'main', size: 1, private: i % 2 === 0, pushed_at: new Date(2026, 0, 20 - i).toISOString() }));
        return { ok: true, status: 200, json: async () => list };
      }
      // repo tree: count how many scans run at the same time
      running++;
      maxRunning = Math.max(maxRunning, running);
      await new Promise(r => setTimeout(r, 5));
      running--;
      return { ok: true, status: 200, json: async () => ({ tree: [] }) };
    };
    try {
      const { scanGitHubUser } = require('../src/userScanner');
      const r = await scanGitHubUser('me', { token: 't', all: true });
      assert.strictEqual(r.totalRepos, 20);
      assert.strictEqual(r.scanned, 20);
      assert.strictEqual(r.skipped, 0);
      assert.strictEqual(r.privateRepos, 10, 'private repos included');
      assert.ok(maxRunning > 1 && maxRunning <= 4, `parallel, at most 4 (was ${maxRunning})`);
    } finally {
      global.fetch = realFetch;
    }
  });
});
