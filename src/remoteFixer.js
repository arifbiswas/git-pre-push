/**
 * Removes CONFIRMED malware from a GitHub repository through the GitHub API,
 * using the login of this PC (GITHUB_TOKEN / GH_TOKEN / gh auth token).
 *
 * Same safety rules as the local cleaner:
 *   - only CONFIRMED findings are fixed, SUSPECT ones are only reported
 *   - a repaired file is scanned again; if malware is left, the file is deleted
 *   - the original stays in the git history, so every fix can be reverted
 */

const { detectMalware, CONFIRMED } = require('./rules/malware');
const { applyRepairs, relatedMalwareFiles } = require('./malwareCleaner');

async function gh(method, path, token, body) {
  const res = await fetch(`https://api.github.com${path}`, {
    method,
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${token}`,
      ...(body ? { 'Content-Type': 'application/json' } : {})
    },
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.message ? `${res.status} ${data.message}` : `GitHub error ${res.status}`);
  return data;
}

const contentsPath = (repo, file) => `/repos/${repo}/contents/${file.split('/').map(encodeURIComponent).join('/')}`;

/**
 * @param {string} repo owner/name
 * @param {string} branch
 * @param {string[]} files repo paths that had CONFIRMED malware
 * @param {string|null} token
 * @returns {Promise<{ status: 'fixed'|'no-login'|'no-permission'|'error', error?: string, files: Array<object> }>}
 */
async function fixRemoteRepo(repo, branch, files, token) {
  if (!token) return { status: 'no-login', files: [] };
  let info;
  try {
    info = await gh('GET', `/repos/${repo}`, token);
  } catch (err) {
    return { status: 'error', error: err.message, files: [] };
  }
  if (!info.permissions || !info.permissions.push) return { status: 'no-permission', files: [] };

  const out = [];
  const confirmedAll = [];
  for (const file of Array.from(new Set(files))) {
    // Inside an archive: cannot be repaired in place.
    if (file.includes('!/')) { out.push({ file, action: 'manual' }); continue; }
    try {
      const cur = await gh('GET', `${contentsPath(repo, file)}?ref=${encodeURIComponent(branch)}`, token);
      if (cur.encoding !== 'base64' || typeof cur.content !== 'string') { out.push({ file, action: 'manual', error: 'File too large for the GitHub API' }); continue; }
      const original = Buffer.from(cur.content, 'base64');
      const findings = detectMalware(file, original).filter(f => f.verdict === CONFIRMED);
      const actionable = findings.filter(f => f.remedy.type !== 'manual' && f.remedy.type !== 'covered');
      if (!actionable.length) { out.push({ file, action: findings.length ? 'manual' : 'clean' }); continue; }
      confirmedAll.push(...actionable);

      let plan = applyRepairs(file, original, findings);
      if (plan.mode === 'repair' && detectMalware(file, plan.content).some(f => f.verdict === CONFIRMED)) {
        plan = { mode: 'quarantine' };
      }

      if (plan.mode === 'repair') {
        await gh('PUT', contentsPath(repo, file), token, {
          message: `security: remove injected malware from ${file}`,
          content: plan.content.toString('base64'),
          sha: cur.sha,
          branch
        });
        out.push({ file, action: 'repaired' });
      } else {
        await gh('DELETE', contentsPath(repo, file), token, {
          message: `security: delete malware file ${file}`,
          sha: cur.sha,
          branch
        });
        out.push({ file, action: 'deleted' });
      }
    } catch (err) {
      out.push({ file, action: 'failed', error: err.message });
    }
  }
  // Scripts a removed malicious IDE task launched (and what they launch): delete them too.
  // A launched file that was only cleaned above is still deleted: what is left is a decoy.
  const done = new Set(out.filter(o => o.action !== 'repaired').map(o => o.file));
  const shas = new Map();
  const related = await relatedMalwareFiles(confirmedAll, async (p) => {
    try {
      const cur = await gh('GET', `${contentsPath(repo, p)}?ref=${encodeURIComponent(branch)}`, token);
      shas.set(p, cur.sha);
      return cur.encoding === 'base64' ? Buffer.from(cur.content, 'base64') : null;
    } catch (_) {
      return null;
    }
  });
  for (const p of related) {
    if (done.has(p) || !shas.has(p)) continue;
    try {
      await gh('DELETE', contentsPath(repo, p), token, { message: `security: delete malware file ${p}`, sha: shas.get(p), branch });
      const prev = out.findIndex(o => o.file === p);
      if (prev >= 0) out.splice(prev, 1);
      out.push({ file: p, action: 'deleted' });
    } catch (err) {
      out.push({ file: p, action: 'failed', error: err.message });
    }
  }
  return { status: 'fixed', files: out };
}

module.exports = { fixRemoteRepo };
