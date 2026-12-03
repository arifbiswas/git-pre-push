/**
 * Arrow-key list picker for the terminal (no dependencies).
 *
 *   ↑/↓ (or k/j) move · Enter select · Esc / q / Ctrl+C cancel
 *
 * items: [{ section: 'Title' }] headers (not selectable) and
 *        [{ value, label, hint }] choices.
 * Resolves to the chosen value, or null when cancelled.
 * Without a TTY it falls back to a numbered list read from stdin.
 */

const readline = require('readline');
const { colors } = require('../reporter');

function numberedFallback(question, choices) {
  console.log(`\n${colors.bold}${question}${colors.reset}`);
  choices.forEach((c, i) => console.log(`  ${String(i + 1).padStart(2)}. ${c.label}${c.hint ? `  ${colors.dim}${c.hint}${colors.reset}` : ''}`));
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => {
    rl.question(`Enter a number (1-${choices.length}): `, (ans) => {
      rl.close();
      const c = choices[Number(ans.trim()) - 1];
      resolve(c ? c.value : null);
    });
  });
}

function select(question, items, { initial } = {}) {
  const choices = items.filter(i => !i.section);
  if (!choices.length) return Promise.resolve(null);
  if (!process.stdin.isTTY || !process.stdout.isTTY) return numberedFallback(question, choices);

  const labelWidth = Math.min(36, Math.max(...choices.map(c => c.label.length)) + 2);
  let index = Math.max(0, choices.findIndex(c => c.value === initial));
  let drawn = 0;

  const render = () => {
    const width = process.stdout.columns || 100;
    const lines = [`${colors.bold}${question}${colors.reset} ${colors.dim}(↑/↓ move · Enter select · Esc exit)${colors.reset}`];
    for (const item of items) {
      if (item.section) {
        lines.push('', `  ${colors.cyan}${item.section}${colors.reset}`);
        continue;
      }
      const active = choices[index] === item;
      const label = item.label.padEnd(labelWidth);
      const room = Math.max(0, width - labelWidth - 8);
      const hint = item.hint && room > 10 ? (item.hint.length > room ? item.hint.slice(0, room - 1) + '…' : item.hint) : '';
      lines.push(active
        ? `  ${colors.green}${colors.bold}❯ ${label}${colors.reset} ${hint}`
        : `    ${label} ${colors.dim}${hint}${colors.reset}`);
    }
    let out = drawn ? `\x1b[${drawn}A\r` : '';
    out += lines.map(l => `\x1b[2K${l}`).join('\n') + '\n';
    process.stdout.write(out);
    drawn = lines.length;
  };

  return new Promise((resolve) => {
    const stdin = process.stdin;
    readline.emitKeypressEvents(stdin);
    const wasRaw = stdin.isRaw;
    stdin.setRawMode(true);
    stdin.resume();
    process.stdout.write('\x1b[?25l'); // hide cursor

    const done = (value) => {
      stdin.removeListener('keypress', onKey);
      stdin.setRawMode(wasRaw);
      stdin.pause();
      process.stdout.write('\x1b[?25h');
      resolve(value);
    };

    const onKey = (str, key = {}) => {
      if (key.ctrl && key.name === 'c') { done(null); return; }
      if (key.name === 'escape' || key.name === 'q') { done(null); return; }
      if (key.name === 'up' || key.name === 'k') index = (index - 1 + choices.length) % choices.length;
      else if (key.name === 'down' || key.name === 'j' || key.name === 'tab') index = (index + 1) % choices.length;
      else if (key.name === 'home') index = 0;
      else if (key.name === 'end') index = choices.length - 1;
      else if (key.name === 'return' || key.name === 'enter') { done(choices[index].value); return; }
      else return;
      render();
    };

    stdin.on('keypress', onKey);
    render();
  });
}

module.exports = { select };
