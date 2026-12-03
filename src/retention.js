/**
 * Records a scan leaves behind are kept for 1 hour, then removed:
 *   ~/.gitsafty/reports/*            scan reports (JSON)
 *   ~/.gitsafty/quarantine/*         backups of removed malware
 *   <repo>/.git/gitsafty-quarantine/*, <repo>/.git/git-safty-quarantine/*
 *   <tmp>/gitsafty-*                 temp folders left by an interrupted scan
 *
 * Runs at the start of every GitSafty command (also from the git hooks), and
 * once more 1 hour after a scan that wrote records (a small detached process),
 * so nothing stays longer than needed even if GitSafty isn't run again soon.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');

const MAX_AGE_MS = 60 * 60 * 1000;

function home() {
  return process.env.HOME || process.env.USERPROFILE || os.homedir();
}

/** Removes a file or folder, also read-only backups (Windows refuses those otherwise). */
function removeAll(p) {
  try {
    fs.rmSync(p, { recursive: true, force: true });
    return true;
  } catch (_) {
    const makeWritable = (q) => {
      try {
        const st = fs.lstatSync(q);
        fs.chmodSync(q, st.isDirectory() ? 0o700 : 0o600);
        if (st.isDirectory()) for (const e of fs.readdirSync(q)) makeWritable(path.join(q, e));
      } catch (_) {}
    };
    makeWritable(p);
    try { fs.rmSync(p, { recursive: true, force: true }); return true; } catch (_) { return false; }
  }
}

/** Folders whose entries are scan records. */
function recordDirs(cwd) {
  const dirs = [
    path.join(home(), '.gitsafty', 'reports'),
    path.join(home(), '.gitsafty', 'quarantine')
  ];
  if (cwd) {
    const gitDir = path.join(cwd, '.git');
    try {
      if (fs.statSync(gitDir).isDirectory()) {
        dirs.push(path.join(gitDir, 'gitsafty-quarantine'), path.join(gitDir, 'git-safty-quarantine'));
      }
    } catch (_) {}
  }
  return dirs;
}

/**
 * Deletes scan records older than maxAgeMs.
 * @returns {string[]} removed paths
 */
function cleanupOldRecords({ cwd = process.cwd(), maxAgeMs = MAX_AGE_MS, now = Date.now() } = {}) {
  const removed = [];
  const old = (p) => {
    try { return now - fs.lstatSync(p).mtimeMs >= maxAgeMs; } catch (_) { return false; }
  };

  for (const dir of recordDirs(cwd)) {
    let entries;
    try { entries = fs.readdirSync(dir); } catch (_) { continue; }
    for (const name of entries) {
      const p = path.join(dir, name);
      if (old(p) && removeAll(p)) removed.push(p);
    }
    // Leave no empty repo quarantine folder behind.
    if (dir.includes(`${path.sep}.git${path.sep}`)) {
      try { if (!fs.readdirSync(dir).length) fs.rmdirSync(dir); } catch (_) {}
    }
  }

  // Temp folders of an interrupted scan (gitsafty-arc-, gitsafty-x-, gitsafty-idx- ...).
  try {
    const tmp = os.tmpdir();
    for (const name of fs.readdirSync(tmp)) {
      if (!name.startsWith('gitsafty-')) continue;
      const p = path.join(tmp, name);
      if (old(p) && removeAll(p)) removed.push(p);
    }
  } catch (_) {}

  return removed;
}

/** True when a record (report, backup) was written since the given time. */
function newRecordsSince(startMs, cwd = process.cwd()) {
  for (const dir of recordDirs(cwd)) {
    let entries;
    try { entries = fs.readdirSync(dir); } catch (_) { continue; }
    for (const name of entries) {
      try { if (fs.lstatSync(path.join(dir, name)).mtimeMs >= startMs - 1000) return true; } catch (_) {}
    }
  }
  return false;
}

/**
 * Starts a small background process that removes this scan's records once
 * they are 1 hour old. It survives closing the terminal; after a reboot the
 * next GitSafty command cleans up instead.
 */
let scheduled = false;
function scheduleCleanup(cwd = process.cwd()) {
  // Not from test runs (they quarantine malware samples in temp repos).
  if (scheduled || process.env.GITSAFTY_NO_SCHEDULED_CLEANUP === '1' || process.env.NODE_TEST_CONTEXT) return;
  scheduled = true;
  try {
    const { spawn } = require('child_process');
    const cli = path.join(__dirname, '..', 'bin', 'cli.js');
    const child = spawn(process.execPath, [cli, 'cleanup', '--wait', String(Math.ceil(MAX_AGE_MS / 1000) + 60)], {
      cwd,
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
      env: { ...process.env, GITSAFTY_NO_SELF_REFRESH: '1' }
    });
    child.unref();
  } catch (_) {}
}

module.exports = { cleanupOldRecords, newRecordsSince, scheduleCleanup, MAX_AGE_MS };
