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

async function listUserRepos(user, token) {
  const repos = [];
  for (let page = 1; page <= 10; page++) {
    const res = await fetch(`https://api.github.com/users/${user}/repos?per_page=100&sort=pushed&page=${page}`, {
      headers: { Accept: 'application/vnd.github+json', ...(token ? { Authorization: `Bearer ${token}` } : {}) }
    });
    if (res.status === 404) throw new Error(`GitHub user "${user}" not found.`);
    if (res.status === 403 || res.status === 429) throw new Error('GitHub limit reached (60 requests per hour without a token). Set GITHUB_TOKEN or run "gh auth login".');
    if (!res.ok) throw new Error(`GitHub error ${res.status}`);
    const data = await res.json();
    repos.push(...data);
    if (data.length < 100) break;
  }
  // The API sorts by pushed time already; keep that order and skip empty repos.
  return repos.filter(r => r.size > 0 && !r.disabled);
}

/**
 * @param {string} userInput username, @username or https://github.com/username
 * @param {{ token?: string, all?: boolean, onRepo?: (repo: string, result: object|null, error?: Error) => void, onBatch?: (size: number, start: number, total: number) => void }} [opts]
 */
async function scanGitHubUser(userInput, { token, all = false, onRepo = () => {}, onBatch = () => {} } = {}) {
  const user = parseUser(userInput);
  if (!user) throw new Error(`Invalid GitHub username: "${userInput}"`);
  token = token || resolveGitHubToken();

  const repos = await listUserRepos(user, token);
  const results = [];
  let index = 0;
  let step = 0;

  while (step !== null && index < repos.length) {
    const batch = repos.slice(index, index + BATCH_STEPS[step]);
    onBatch(batch.length, index, repos.length);
    let hit = false;
    for (const r of batch) {
      try {
        const res = await scanGitHubRepo(`${r.full_name}/tree/${r.default_branch}`, { token });
        const infected = res.findings.some(isHit);
        hit = hit || infected;
        results.push({ ...res, repo: r.full_name, infected });
        onRepo(r.full_name, res);
      } catch (err) {
        results.push({ repo: r.full_name, error: err.message, findings: [] });
        onRepo(r.full_name, null, err);
        if (/limit/i.test(err.message)) { step = null; break; }
      }
    }
    index += batch.length;
    // all: every repo, in batches of 10. Otherwise 10 -> 5 -> 3 -> 2 -> 1 while clean.
    if (step !== null) step = all ? 0 : nextBatchSize(step, hit);
  }

  return { user, totalRepos: repos.length, scanned: results.length, skipped: repos.length - index, results };
}

async function runUserScan(userInput, { fix = true, all = false } = {}) {
  const token = resolveGitHubToken();
  console.log(`\n${colors.cyan}Listing GitHub repos of ${userInput} (newest first)...${colors.reset}`);
  const summary = await scanGitHubUser(userInput, {
    token,
    all,
    onBatch: (size, start, total) =>
      console.log(`\n${colors.bold}Batch of ${size}${colors.reset} ${colors.dim}(repos ${start + 1}-${start + size} of ${total})${colors.reset}`),
    onRepo: (name, res, err) => {
      if (err) return console.log(`  ${colors.yellow}? ${name}${colors.reset} ${colors.dim}${err.message}${colors.reset}`);
      const bad = res.findings.filter(isHit);
      if (!bad.length) return console.log(`  ${colors.green}✔ ${name}${colors.reset} ${colors.dim}${res.scannedFiles} files${colors.reset}`);
      console.log(`  ${colors.red}✖ ${name}${colors.reset} ${colors.red}${bad.length} threat(s)${colors.reset}`);
      for (const f of bad.slice(0, 10)) console.log(`     ${colors.red}${f.name}${colors.reset} ${colors.dim}${f.filePath}${colors.reset}`);
    }
  });

  const infected = summary.results.filter(r => r.infected);
  console.log(`\n${colors.bold}Scanned ${summary.scanned} of ${summary.totalRepos} repos of ${summary.user}.${colors.reset}`);
  if (summary.skipped) console.log(`${colors.dim}Stopped early: the last batches were clean, ${summary.skipped} older repo(s) not scanned.${colors.reset}`);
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

module.exports = { scanGitHubUser, runUserScan, nextBatchSize, parseUser, BATCH_STEPS };
