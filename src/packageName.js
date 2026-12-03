/**
 * npm package names. GitSafty was published as `@arifbiswas/git-pre-push`
 * until 1.1.1 and is now `gitsafty`. Old installs are moved over by
 * updateNotifier.migrateFromLegacy().
 */
const path = require('path');

const PACKAGE_NAME = 'gitsafty';
const LEGACY_PACKAGE_NAME = '@arifbiswas/git-pre-push';

// bin/cli.js of either package inside some node_modules folder.
const CLI_IN_NODE_MODULES = /\/node_modules\/(?:gitsafty|@arifbiswas\/git-pre-push)\/bin\/cli\.js$/;

/** True when this running copy was installed under the old package name. */
function isLegacyCopy() {
  try {
    return require(path.join(__dirname, '..', 'package.json')).name === LEGACY_PACKAGE_NAME;
  } catch (_) {
    return false;
  }
}

module.exports = { PACKAGE_NAME, LEGACY_PACKAGE_NAME, CLI_IN_NODE_MODULES, isLegacyCopy };
