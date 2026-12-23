// Runs on GitHub every Monday: makes a new password, locks the site with it, and writes it in a draft release.
// Drafts are visible only to people who can edit this repository. Nothing secret is printed, because the logs are public.
import fs from 'node:fs';
import zlib from 'node:zlib';
import { createCipheriv, createDecipheriv, pbkdf2Sync, randomBytes, randomInt } from 'node:crypto';

const { SITE_KEY = '', GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_API_URL = 'https://api.github.com' } = process.env, TAG = 'mot-de-passe';
const stop = m => { console.error(m); process.exit(1); };
const key = Buffer.from(SITE_KEY.trim(), 'base64url'); if (key.length !== 32) stop('The secret SITE_KEY is missing or incomplete.');

let site;
try { const b = fs.readFileSync('site.enc'), d = createDecipheriv('aes-256-gcm', key, b.subarray(0, 12)); d.setAuthTag(b.subarray(-16)); site = JSON.parse(zlib.gunzipSync(Buffer.concat([d.update(b.subarray(12, -16)), d.final()]))); }
catch { stop('SITE_KEY does not open site.enc. The site keeps its current password.'); }

const abc = 'abcdefghjkmnpqrstuvwxyz23456789', group = () => Array.from({ length: 5 }, () => abc[randomInt(abc.length)]).join('');
const password = [group(), group(), group(), group()].join('-'), n = 600000, salt = randomBytes(16), iv = randomBytes(12);
const c = createCipheriv('aes-256-gcm', pbkdf2Sync(password.replaceAll('-', ''), salt, n, 32, 'sha256'), iv), data = Buffer.concat([c.update(site.html, 'utf8'), c.final(), c.getAuthTag()]), b64 = b => b.toString('base64');

const api = async (method, path, body) => {
  const r = await fetch(`${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}/releases${path}`, { method, headers: { authorization: `Bearer ${GITHUB_TOKEN}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' }, body: body && JSON.stringify(body) });
  if (!r.ok) stop(`GitHub refused to save the password (${method}, ${r.status}). The site keeps its current password.`); return r.status === 204 ? null : r.json();
};
const mine = (await api('GET', '?per_page=100')).filter(r => r.tag_name === TAG || r.name === 'Mot de passe de la semaine');
for (const r of mine.filter(r => !r.draft)) await api('DELETE', `/${r.id}`);   // published by mistake: take it down
const draft = mine.find(r => r.draft), old = /Mot de passe : `([^`]+)`/.exec(draft?.body || '')?.[1];
const day = new Intl.DateTimeFormat('fr-FR', { dateStyle: 'full', timeStyle: 'short', timeZone: 'Africa/Casablanca' }).format(new Date());
const body = `## Mot de passe : \`${password}\`

Créé le ${day}. Il marche environ 10 minutes après, jusqu’au prochain changement, lundi.
${old ? `\nAncien mot de passe, qui ne marche plus : \`${old}\`\n` : ''}
**Ne cliquez jamais sur « Publish release »** : ce texte deviendrait public. Laissez-le en brouillon.

Pour changer le mot de passe tout de suite : onglet Actions, « Mot de passe de la semaine », « Run workflow ».`;
const save = { tag_name: TAG, name: 'Mot de passe de la semaine', body, draft: true };
await (draft ? api('PATCH', `/${draft.id}`, save) : api('POST', '', save));

fs.mkdirSync('_site', { recursive: true });
fs.writeFileSync('_site/index.html', site.gate.replace('__PAYLOAD__', () => JSON.stringify({ n, salt: b64(salt), iv: b64(iv), data: b64(data) })));
fs.writeFileSync('_site/robots.txt', 'User-agent: *\nDisallow: /\n');
console.log('New password saved in the draft release. Site locked with it.');
