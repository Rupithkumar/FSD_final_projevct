const http = require('node:http');
const path = require('node:path');
const fs = require('node:fs/promises');
const { DatabaseSync } = require('node:sqlite');
const { randomBytes, scrypt, timingSafeEqual } = require('node:crypto');
const { promisify } = require('node:util');

const derive = promisify(scrypt);
const db = new DatabaseSync(process.env.DATABASE_PATH || path.join(__dirname, 'users.db'));
db.exec('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)');
const assets = new Map([
  ['index.html', 'text/html'], ['alerts.html', 'text/html'], ['login.html', 'text/html'],
  ['signup.html', 'text/html'], ['styles.css', 'text/css'], ['script.js', 'text/javascript'],
  ['trackmap.png', 'image/png']
]);

function reply(res, code, body, type = 'text/plain') {
  res.writeHead(code, {'Content-Type': type, 'X-Content-Type-Options': 'nosniff'});
  res.end(body);
}

async function hash(password) {
  const salt = randomBytes(16).toString('hex');
  const derived = await derive(password, salt, 64);
  return 'scrypt:' + salt + ':' + derived.toString('hex');
}

async function handle(req, res) {
  const route = new URL(req.url, 'http://localhost').pathname;
  if (req.method === 'GET') {
    const file = route === '/' ? 'index.html' : route.slice(1);
    if (!assets.has(file)) return reply(res, 404, 'Page not found');
    return reply(res, 200, await fs.readFile(path.join(__dirname, file)), assets.get(file));
  }
  if (req.method !== 'POST' || !['/login', '/signup'].includes(route)) {
    return reply(res, 404, 'Page not found');
  }
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 8192) return reply(res, 413, 'Form too large');
    chunks.push(chunk);
  }
  const body = Buffer.concat(chunks).toString();
  let data;
  try {
    data = req.headers['content-type']?.startsWith('application/json')
      ? JSON.parse(body) : Object.fromEntries(new URLSearchParams(body));
  } catch {
    return reply(res, 400, 'Invalid form');
  }
  const username = data?.username?.trim?.();
  const password = data?.password;
  if (!username || username.length > 128 || typeof password !== 'string' || !password || password.length > 512) {
    return reply(res, 400, 'Enter a username and password');
  }
  if (route === '/signup') {
    const result = db.prepare('INSERT INTO users(username,password) VALUES (?,?) ON CONFLICT(username) DO NOTHING')
      .run(username, await hash(password));
    return result.changes ? reply(res, 200, 'Signup successful!') : reply(res, 409, 'Username already exists.');
  }
  const row = db.prepare('SELECT password FROM users WHERE username=?').get(username);
  const parts = /^scrypt:([0-9a-f]{32}):([0-9a-f]{128})$/.exec(row?.password || '');
  const derived = await derive(password, parts?.[1] || 'missing-account', 64);
  if (!parts || !timingSafeEqual(derived, Buffer.from(parts[2], 'hex'))) {
    return reply(res, 401, 'Invalid credentials.');
  }
  reply(res, 200, 'Login successful!');
}

async function start() {
  // Upgrade pre-existing local development databases before accepting requests.
  for (const row of db.prepare('SELECT id,password FROM users').all()) {
    if (typeof row.password === 'string' && !/^scrypt:[0-9a-f]{32}:[0-9a-f]{128}$/.test(row.password)) {
      db.prepare('UPDATE users SET password=? WHERE id=? AND password=?')
        .run(await hash(row.password), row.id, row.password);
    }
  }
  http.createServer((req, res) => handle(req, res).catch(() => reply(res, 500, 'Request failed')))
    .listen(Number(process.env.PORT || 3000));
}

start().catch(() => { console.error('Unable to initialize account database'); process.exitCode = 1; });
