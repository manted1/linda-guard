#!/usr/bin/env node
// Usage:  linda scan reply.txt     check a chatbot reply
//         linda clean page.html    clean a document before the model reads it
import { readFileSync } from 'node:fs';
import { scanReply, cleanDocument } from './index.js';

const [cmd, file] = process.argv.slice(2);
if (!['scan', 'clean'].includes(cmd) || !file) {
  console.error('Usage: linda scan <file> | linda clean <file>');
  process.exit(2);
}
const text = readFileSync(file, 'utf8');
if (cmd === 'scan') {
  const found = scanReply(text);
  if (!found.length) { console.log('No issues found.'); process.exit(0); }
  for (const f of found) console.log('[' + f.type + '] ' + f.message + ': ' + f.match.slice(0, 60));
  process.exit(1);
}
const res = cleanDocument(text);
for (const r of res.removed) console.error('removed ' + r.count + ' x ' + r.kind);
for (const w of res.warnings) console.error('warning: ' + w);
console.log(res.text);
