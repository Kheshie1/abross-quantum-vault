// node build.js → index.html (one self-contained file)
const fs = require('fs');
const part = f => { const s = fs.readFileSync(f, 'utf8'); if (/<\/script/i.test(s)) throw new Error(f + ' contains </script'); return s; };
let html = fs.readFileSync(process.argv[2] || 'index.src.html', 'utf8');
for (const [mark, file] of [['<!--WORDS-->', 'bip39-en.js'], ['<!--CORE-->', 'qvault-core.js'], ['<!--MLDSA-->', 'mldsa.js']]) html = html.replace(mark, () => part(file));
fs.writeFileSync('index.html', html); console.log('index.html', html.length, 'bytes');
