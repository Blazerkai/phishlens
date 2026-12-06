// Builds PhishLens for Vercel with the Build Output API (https://vercel.com/docs/build-output-api/v3):
//   static/            hashed client assets, served by Vercel's CDN
//   functions/api.func the Express server (API + SPA shell behind the password gate)
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const out = path.join(root, '.vercel/output');
const func = path.join(out, 'functions/api.func');
const run = (cmd) => execSync(cmd, { cwd: root, stdio: 'inherit' });
const copy = (from, to, opts = {}) => fs.cpSync(path.join(root, from), to, { recursive: true, ...opts });

fs.rmSync(out, { recursive: true, force: true });

run('npm run typecheck -w server');
run('npm run build -w client');

// Static: everything the client build produced except index.html (that one goes through the gate).
copy('client/dist', path.join(out, 'static'), { filter: (src) => path.basename(src) !== 'index.html' || path.dirname(src) !== path.join(root, 'client/dist') });

// Function layout mirrors the repo so the server's relative paths resolve:
//   server/dist/index.mjs  -> serverRoot = func/, client dist = func/client/dist
run(
  `npx esbuild server/src/vercel.ts --bundle --platform=node --format=esm --target=node22 ` +
    `--external:better-sqlite3 --outfile=${path.relative(root, func)}/server/dist/index.mjs ` +
    `--banner:js="import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);"`,
);
copy('client/dist/index.html', path.join(func, 'client/dist/index.html'));
copy('server/config', path.join(func, 'config'));

// better-sqlite3 ships N-API prebuilds; keep only the Linux glibc x64 one Vercel runs.
const sqlite = path.join(func, 'node_modules/better-sqlite3');
copy('node_modules/better-sqlite3/lib', path.join(sqlite, 'lib'));
copy('node_modules/better-sqlite3/package.json', path.join(sqlite, 'package.json'));
copy('node_modules/better-sqlite3/prebuilds/linux-x64.node', path.join(sqlite, 'prebuilds/linux-x64.node'));

fs.writeFileSync(path.join(func, 'package.json'), JSON.stringify({ type: 'module' }));
fs.writeFileSync(
  path.join(func, '.vc-config.json'),
  JSON.stringify({ runtime: 'nodejs22.x', handler: 'server/dist/index.mjs', launcherType: 'Nodejs', shouldAddHelpers: false, maxDuration: 300 }, null, 2),
);

fs.writeFileSync(
  path.join(out, 'config.json'),
  JSON.stringify(
    {
      version: 3,
      routes: [
        { src: '^/assets/(.*)$', headers: { 'cache-control': 'public, max-age=31536000, immutable' }, continue: true },
        { handle: 'filesystem' },
        { src: '^/(.*)$', dest: '/api' },
      ],
    },
    null,
    2,
  ),
);
console.log('Vercel build output written to .vercel/output');
