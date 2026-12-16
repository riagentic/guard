#!/bin/sh
set -e
node - <<'JS'
const fs = require('fs');
fs.writeFileSync('data.json', JSON.stringify({ok: true, n: 4}));
const d = JSON.parse(fs.readFileSync('data.json', 'utf8'));
if (d.n !== 4) process.exit(1);
fs.mkdirSync('sub', {recursive: true});
fs.writeFileSync('sub/t.txt', 'node\n');
if (fs.readFileSync('sub/t.txt', 'utf8') !== 'node\n') process.exit(1);
JS
rm -rf data.json sub
echo ok
