/**
 * Automatically executed on npm postinstall
 */

const { installHook, refreshInstalledHooks, autoGlobalSetup } = require('../src/installer');
const { isGitRepo } = require('../src/utils/git');

function main() {
  // In CI or production install without git, exit gracefully
  if (process.env.CI || process.env.CONTINUOUS_INTEGRATION) {
    return;
  }

  // Upgrade an existing global install so it also scans clones and pulls.
  // Only for a global install (npm i -g), so a project dependency never
  // points the device-wide hooks at its own node_modules.
  const isGlobalInstall = process.env.npm_config_global === 'true';
  const refreshed = isGlobalInstall ? refreshInstalledHooks() : null;
  if (refreshed) {
    console.log(`[git-safty] 🛡️ Global hooks updated (push + clone + pull malware scan) in ${refreshed}`);
  } else if (isGlobalInstall && autoGlobalSetup().installed) {
    console.log('[git-safty] 🛡️ Every git repository on this PC is now protected (push + clone + pull malware scan).');
  }

  if (!isGlobalInstall) {
    // npm can't make a package install globally on its own; say it clearly.
    console.log('[git-safty] Installed in this project only. To protect every repo on this PC and get the `gitsafty` command:');
    console.log('[git-safty]   npm install -g @arifbiswas/git-pre-push');
  }

  // When installed as a dependency, process.env.INIT_CWD points to the parent project
  const targetDir = process.env.INIT_CWD || process.cwd();

  if (isGitRepo(targetDir)) {
    const result = installHook(targetDir);
    if (result.success) {
      console.log(`[git-safty] 🛡️ Pre-push security hook installed in ${targetDir}`);
    }
  }
}

// A postinstall error must never make `npm install` fail: explain and move on.
try {
  main();
} catch (err) {
  console.warn(`[git-safty] Installed, but hook setup did not finish: ${err && err.message}`);
  try {
    const { hintForError } = require('../src/doctor');
    const hint = hintForError(err);
    console.warn(`[git-safty] ${hint.problem}`);
    for (const c of hint.commands) console.warn(`    ${c}`);
  } catch (_) {}
  console.warn('[git-safty] Check everything with: gitsafty doctor');
}

