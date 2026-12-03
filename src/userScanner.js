/**
 * Scans the repositories of a GitHub user (or organisation) without cloning.
 *
 * Scanning every repo of a big account is slow and burns the rate limit, so
 * repos are scanned newest-pushed first in batches whose size adapts:
 *   - a batch with malware      -> next batch is 10 again
 *   - a clean batch             -> next batch steps down 10 -> 5 -> 3 -> 2 -> 1
 *   - a clean batch of size 1   -> stop
 */

const { scanGitHubRepo } = require('./remoteDeepScan');
const { resolveGitHubToken } = require('./remoteScanner');
const { colors } = require('./reporter');

const BATCH_STEPS = [10, 5, 3, 2, 1];

/** Next batch size: back to the first step on a hit, otherwise one step down (null = stop). */
function nextBatchSize(step, hit) {
  if (hit) return 0;
  return step + 1 < BATCH_STEPS.length ? step + 1 : null;
}

function isHit(finding) {
  return finding.severity === 'CRITICAL' || finding.verdict === 'CONFIRMED';
}

function parseUser(input) {
  const clean = String(input || '').trim().replace(/^@/, '')
    .replace(/^https?:\/\/(www\.)?github\.com\//, '').split('/')[0];
  return /^[A-Za-z0-9-]{1,39}$/.test(clean) ? clean : null;
}

async function ghGet(url, token) {
  const res = await fetch(`https://api.github.com${url}`, {
    headers: { Accept: 'application/vnd.github+json', ...(token ? { Authorization: `Bearer ${token}` } : {}) }
  });
  if (res.status === 403 || res.status === 429) throw new Error('GitHub limit reached (60 requests per hour without a token). Set GITHUB_TOKEN or run "gh auth login".');
  return res;
}

async function listPages(url, token) {
  const out = [];
  const sep = url.includes('?') ? '&' : '?';
  for (let page = 1; page <= 10; page++) {
    const res = await ghGet(`${url}${sep}per_page=100&page=${page}`, token);
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`GitHub error ${res.status}`);
    const data = await res.json();
    out.push(...data);
    if (data.length < 100) break;
  }
  return out;
}

/**
 * Every repo of a user or organization that this login can see, PRIVATE ones included:
 *   your own account      -> /user/repos (owner, all visibilities)
 *   an organization       -> /orgs/<org>/repos?type=all (private ones if you are a member)
 *   another user          -> public repos + private ones you collaborate on
 * Without a token GitHub only shows public repos.
 * @returns {Promise<{ repos: object[], privateCount: number, canSeePrivate: boolean }>}
 */
async function listUserRepos(user, token) {
  let repos = null;
  let canSeePrivate = false;

  if (token) {
    const me = await ghGet('/user', token);
    const login = me.ok ? (await me.json()).login : null;
    if (login && login.toLowerCase() === user.toLowerCase()) {
      repos = await listPages('/user/repos?affiliation=owner&visibility=all&sort=pushed', token);
      canSeePrivate = true;
    }
  }

  if (!repos) {
    const info = await ghGet(`/users/${user}`, token);
    if (info.status === 404) throw new Error(`GitHub user "${user}" not found.`);
    if (!info.ok) throw new Error(`GitHub error ${info.status}`);
    const isOrg = (await info.json()).type === 'Organization';
    if (isOrg) {
      repos = await listPages(`/orgs/${user}/repos?type=all&sort=pushed`, token);
      canSeePrivate = !!token;
    } else {
      repos = await listPages(`/users/${user}/repos?type=owner&sort=pushed`, token) || [];
      if (token) {
        // Private repos of this user that you were invited to.
        const shared = await listPages('/user/repos?affiliation=collaborator,organization_member&visibility=private', token) || [];
        repos.push(...shared.filter(r => r.owner && r.owner.login.toLowerCase() === user.toLowerCase()));
      }
    }
  }

  const seen = new Set();
  const list = (repos || [])
    .filter(r => !seen.has(r.full_name) && seen.add(r.full_name))
    .filter(r => r.size > 0 && !r.disabled)
    .sort((a, b) => new Date(b.pushed_at || 0) - new Date(a.pushed_at || 0)); // newest first
  return { repos: list, privateCount: list.filter(r => r.private).length, canSeePrivate };
}

/** Runs fn over items, at most `limit` at a time. Stops starting new ones once stop() is true. */
async function pool(items, limit, fn, stop = () => false) {
  let next = 0;
  const worker = async () => {
    while (next < items.length && !stop()) {
      const i = next++;
      await fn(items[i], i);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
}

const CONCURRENCY = 4;

/**
 * @param {string} userInput username, @username or https://github.com/username
 * @param {{ token?: string, all?: boolean, concurrency?: number,
 *   onRepo?: (repo: string, result: object|null, error?: Error) => void,
 *   onBatch?: (size: number, start: number, total: number) => void }} [opts]
 *   all: every repo at once (4 in parallel), private ones included when there is a login.
 *   Otherwise smart batches 10 -> 5 -> 3 -> 2 -> 1 while clean (each batch in parallel).
 */
async function scanGitHubUser(userInput, { token, all = false, concurrency = CONCURRENCY, onRepo = () => {}, onBatch = () => {} } = {}) {
  const user = parseUser(userInput);
  if (!user) throw new Error(`Invalid GitHub username: "${userInput}"`);
  token = token || resolveGitHubToken();

  const listed = await listUserRepos(user, token);
  const repos = listed.repos;
  const results = [];
  let limitHit = false;

  const scanBatch = async (batch) => {
    const slots = new Array(batch.length);
    let hit = false;
    await pool(batch, concurrency, async (r, i) => {
      try {
        const res = await scanGitHubRepo(`${r.full_name}/tree/${r.default_branch}`, { token });
        const infected = res.findings.some(isHit);
        hit = hit || infected;
        slots[i] = { ...res, repo: r.full_name, private: !!r.private, infected };
        onRepo(r.full_name, res);
      } catch (err) {
        slots[i] = { repo: r.full_name, private: !!r.private, error: err.message, findings: [] };
        onRepo(r.full_name, null, err);
        if (/limit/i.test(err.message)) limitHit = true;
      }
    }, () => limitHit);
    results.push(...slots.filter(Boolean));
    return hit;
  };

  let index = 0;
  if (all) {
    onBatch(repos.length, 0, repos.length);
    await scanBatch(repos);
    index = repos.length;
  } else {
    let step = 0;
    while (!limitHit && index < repos.length) {
      const batch = repos.slice(index, index + BATCH_STEPS[step]);
      onBatch(batch.length, index, repos.length);
      const hit = await scanBatch(batch);
      index += batch.length;
      step = nextBatchSize(step, hit);
      if (step === null) break;
    }
  }

  return {
    user,
    totalRepos: repos.length,
    privateRepos: repos.filter(r => r.private).length,
    canSeePrivate: listed.canSeePrivate,
    hasToken: !!token,
    scanned: results.length,
    skipped: limitHit ? repos.length - results.length : repos.length - index,
    limitHit,
    results
  };
}

async function runUserScan(userInput, { fix = true, all = false } = {}) {
  // Private repos need a login: the one on this PC is used as is; otherwise a token is
  // asked for once (saved encrypted). Skipped -> public repos only.
  const { token } = await require('./scanToken').getScanToken();
  console.log(`\n${colors.cyan}Listing GitHub repos of ${userInput}${token ? ', private ones included' : ' (public only, no GitHub login)'}...${colors.reset}`);
  const summary = await scanGitHubUser(userInput, {
    token,
    all,
    onBatch: (size, start, total) => console.log(all
      ? `\n${colors.bold}Scanning all ${total} repos at once${colors.reset} ${colors.dim}(${CONCURRENCY} in parallel)${colors.reset}`
      : `\n${colors.bold}Batch of ${size}${colors.reset} ${colors.dim}(repos ${start + 1}-${start + size} of ${total})${colors.reset}`),
    onRepo: (name, res, err) => {
      if (err) return console.log(`  ${colors.yellow}? ${name}${colors.reset} ${colors.dim}${err.message}${colors.reset}`);
      const bad = res.findings.filter(isHit);
      if (!bad.length) return console.log(`  ${colors.green}✔ ${name}${colors.reset} ${colors.dim}${res.scannedFiles} files${colors.reset}`);
      console.log(`  ${colors.red}✖ ${name}${colors.reset} ${colors.red}${bad.length} threat(s)${colors.reset}`);
      for (const f of bad.slice(0, 10)) console.log(`     ${colors.red}${f.name}${colors.reset} ${colors.dim}${f.filePath}${colors.reset}`);
    }
  });

  const infected = summary.results.filter(r => r.infected);
  console.log(`\n${colors.bold}Scanned ${summary.scanned} of ${summary.totalRepos} repos of ${summary.user}${colors.reset} ${colors.dim}(${summary.privateRepos} private)${colors.reset}`);
  if (!summary.hasToken) {
    console.log(`${colors.yellow}⚠ Private repos were not scanned: no GitHub login on this PC.${colors.reset} ${colors.dim}Run "gh auth login" (or set GITHUB_TOKEN) and scan again.${colors.reset}`);
  } else if (!summary.canSeePrivate) {
    console.log(`${colors.dim}Private repos of another account are only scanned when you were invited to them.${colors.reset}`);
  }
  if (summary.limitHit) console.log(`${colors.yellow}⚠ GitHub limit reached: ${summary.skipped} repo(s) not scanned. Try again in an hour.${colors.reset}`);
  else if (summary.skipped) console.log(`${colors.dim}Stopped early: the last batches were clean, ${summary.skipped} older repo(s) not scanned. Scan everything: --all${colors.reset}`);
  if (!infected.length) {
    console.log(`${colors.green}${colors.bold}✔ No malware found.${colors.reset}\n`);
    return 0;
  }
  console.log(`${colors.red}${colors.bold}✖ Malware found in: ${infected.map(r => r.repo).join(', ')}${colors.reset}`);
  if (!fix) {
    console.log(`${colors.dim}Not fixed (--no-fix).${colors.reset}\n`);
    return 1;
  }
  return (await fixInfected(infected, token)) ? 0 : 1;
}

/** Removes CONFIRMED malware on GitHub with this PC's login. Returns true when every repo is clean. */
async function fixInfected(infected, token) {
  const { fixRemoteRepo } = require('./remoteFixer');
  let allFixed = true;
  console.log(`\n${colors.cyan}${colors.bold}Fixing malware on GitHub with this PC's login...${colors.reset}`);
  for (const r of infected) {
    const confirmed = r.findings.filter(f => f.verdict === 'CONFIRMED' && f.category === 'malware').map(f => f.filePath);
    const suspect = Array.from(new Set(r.findings.filter(f => isHit(f) && !confirmed.includes(f.filePath)).map(f => f.filePath)));
    const res = await fixRemoteRepo(r.repo, r.branch, confirmed, token);
    if (res.status === 'no-login') {
      console.log(`  ${colors.yellow}✖ ${r.repo}: not logged in to GitHub on this PC. Run "gh auth login" or set GITHUB_TOKEN, then scan again.${colors.reset}`);
      allFixed = false;
      continue;
    }
    if (res.status === 'no-permission') {
      console.log(`  ${colors.yellow}✖ ${r.repo}: no permission to fix this repo. Ask the owner to remove the malware, or get write access.${colors.reset}`);
      allFixed = false;
      continue;
    }
    if (res.status === 'error') {
      console.log(`  ${colors.yellow}✖ ${r.repo}: could not fix (${res.error}).${colors.reset}`);
      allFixed = false;
      continue;
    }
    for (const f of res.files) {
      if (f.action === 'repaired') console.log(`  ${colors.green}✔ ${r.repo}: removed malware from ${f.file}${colors.reset}`);
      else if (f.action === 'deleted') console.log(`  ${colors.green}✔ ${r.repo}: deleted malware file ${f.file}${colors.reset}`);
      else if (f.action === 'clean') console.log(`  ${colors.dim}✔ ${r.repo}: ${f.file} is already clean${colors.reset}`);
      else {
        allFixed = false;
        console.log(`  ${colors.yellow}✖ ${r.repo}: ${f.file} needs a manual fix${f.error ? ` (${f.error})` : ''}${colors.reset}`);
      }
    }
    for (const file of suspect) {
      allFixed = false;
      console.log(`  ${colors.yellow}? ${r.repo}: ${file} looks suspicious, check it yourself (not changed)${colors.reset}`);
    }
  }
  console.log(allFixed
    ? `\n${colors.green}${colors.bold}✔ All malware removed. Run "git pull" in your local copies, and scan the PC that pushed it.${colors.reset}\n`
    : `\n${colors.yellow}${colors.bold}Some repos still need attention (see above).${colors.reset}\n`);
  return allFixed;
}

module.exports = { scanGitHubUser, runUserScan, listUserRepos, nextBatchSize, parseUser, BATCH_STEPS };
