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
      const data = /\/users\/u\/repos/.test(url)
        ? Array.from({ length: 30 }, (_, i) => ({ full_name: `u/r${i}`, default_branch: 'main', size: 1 }))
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
