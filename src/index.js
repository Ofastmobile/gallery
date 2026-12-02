// Gallery Worker
// Bindings: DB (D1), MEDIA (R2), ASSETS (public folder)
// Secret needed: ADMIN_PASSWORD

const MAX_UPLOAD = 100 * 1024 * 1024; // 100 MB per file
const MAX_THUMB = 2 * 1024 * 1024; // 2 MB per thumbnail
const SESSION_DAYS = 30;
const COOKIE = 'gallery_session';
const enc = new TextEncoder();

// ---------- small helpers ----------

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers },
  });

const toHex = (buf) =>
  [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

async function hmac(secret, text) {
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return toHex(await crypto.subtle.sign('HMAC', key, enc.encode(text)));
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

function getCookie(request, name) {
  const all = request.headers.get('Cookie') || '';
  for (const part of all.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return null;
}

function makeSlug(len = 10) {
  const chars = 'abcdefghjkmnpqrstuvwxyz23456789';
  const bytes = crypto.getRandomValues(new Uint8Array(len));
  return [...bytes].map((b) => chars[b % chars.length]).join('');
}

const cleanInt = (v) => {
  const n = parseInt(v, 10);
  return Number.isFinite(n) && n >= 0 ? n : 0;
};

function extFor(contentType, type) {
  const map = {
    'image/jpeg': 'jpg',
    'image/png': 'png',
    'image/webp': 'webp',
    'video/mp4': 'mp4',
    'video/quicktime': 'mov',
    'video/webm': 'webm',
  };
  return map[contentType.split(';')[0].trim()] || (type === 'video' ? 'mp4' : 'jpg');
}

const photoOut = (p) => ({
  id: p.id,
  type: p.type,
  src: '/media/' + p.file_key,
  thumb: p.thumb_key ? '/media/' + p.thumb_key : p.type === 'image' ? '/media/' + p.file_key : null,
  name: p.original_name,
  w: p.width,
  h: p.height,
  size: p.size,
  order: p.sort_order,
});

// ---------- auth ----------

async function isAdmin(request, env) {
  if (!env.ADMIN_PASSWORD) return false;
  const token = getCookie(request, COOKIE);
  if (!token) return false;
  const [exp, sig] = token.split('.');
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  const expected = await hmac(env.ADMIN_PASSWORD, 'session.' + exp);
  return safeEqual(sig, expected);
}

async function login(request, env) {
  if (!env.ADMIN_PASSWORD) {
    return json({ error: 'ADMIN_PASSWORD is not set on the Worker yet' }, 500);
  }
  const body = await request.json().catch(() => ({}));
  const given = await hmac('login', String(body.password || ''));
  const real = await hmac('login', env.ADMIN_PASSWORD);
  if (!safeEqual(given, real)) {
    await new Promise((r) => setTimeout(r, 800));
    return json({ error: 'Wrong password' }, 401);
  }
  const exp = Date.now() + SESSION_DAYS * 86400000;
  const sig = await hmac(env.ADMIN_PASSWORD, 'session.' + exp);
  return json({ ok: true }, 200, {
    'Set-Cookie': `${COOKIE}=${exp}.${sig}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`,
  });
}

// ---------- public ----------

async function publicGallery(env, slug) {
  const g = await env.DB.prepare(
    'SELECT id, title, message, event_date, cover_photo_id FROM galleries WHERE slug = ?'
  )
    .bind(slug)
    .first();
  if (!g) return json({ error: 'Gallery not found' }, 404);
  const { results } = await env.DB.prepare(
    'SELECT id, type, file_key, thumb_key, original_name, width, height, size, sort_order FROM photos WHERE gallery_id = ? ORDER BY sort_order, id'
  )
    .bind(g.id)
    .all();
  return json({
    title: g.title,
    message: g.message,
    date: g.event_date,
    cover: g.cover_photo_id,
    photos: results.map(photoOut),
  });
}

async function serveMedia(request, env, key) {
  if (!/^g\/\d+\/[A-Za-z0-9._-]+$/.test(key)) return new Response('Not found', { status: 404 });

  const object = await env.MEDIA.get(key, { range: request.headers, onlyIf: request.headers });
  if (!object) return new Response('Not found', { status: 404 });

  const headers = new Headers();
  object.writeHttpMetadata(headers);
  headers.set('etag', object.httpEtag);
  headers.set('Accept-Ranges', 'bytes');
  headers.set('Cache-Control', 'public, max-age=31536000, immutable');

  // Condition failed (browser already has the file)
  if (!object.body) return new Response(null, { status: 304, headers });

  let status = 200;
  if (object.range) {
    const r = object.range;
    const offset = r.offset ?? Math.max(0, object.size - (r.suffix ?? object.size));
    const length = r.length ?? object.size - offset;
    headers.set('Content-Range', `bytes ${offset}-${offset + length - 1}/${object.size}`);
    status = 206;
  }
  return new Response(object.body, { status, headers });
}

async function download(env, idStr) {
  const id = Number(idStr);
  if (!id) return new Response('Not found', { status: 404 });
  const p = await env.DB.prepare('SELECT file_key, original_name FROM photos WHERE id = ?')
    .bind(id)
    .first();
  if (!p) return new Response('Not found', { status: 404 });
  const object = await env.MEDIA.get(p.file_key);
  if (!object) return new Response('Not found', { status: 404 });

  const ext = p.file_key.split('.').pop();
  const base = (p.original_name || 'file').replace(/\.[^.]+$/, '') || 'file';
  const safe = base.replace(/[^A-Za-z0-9._ ()]/g, '_');
  const filename = `${safe}.${ext}`;

  const headers = new Headers();
  object.writeHttpMetadata(headers);
  headers.set('Content-Length', String(object.size));
  headers.set(
    'Content-Disposition',
    `attachment; filename="${filename}"; filename*=UTF-8''${encodeURIComponent(base + '.' + ext)}`
  );
  headers.set('Cache-Control', 'private, max-age=3600');
  return new Response(object.body, { headers });
}

// ---------- admin ----------

async function listGalleries(env) {
  const { results } = await env.DB.prepare(
    `SELECT g.id, g.title, g.slug, g.event_date, g.created_at, g.cover_photo_id,
       (SELECT COUNT(*) FROM photos p WHERE p.gallery_id = g.id) AS photo_count,
       (SELECT CASE WHEN p.thumb_key IS NOT NULL THEN p.thumb_key
                    WHEN p.type = 'image' THEN p.file_key END
          FROM photos p WHERE p.gallery_id = g.id
          ORDER BY (p.id = g.cover_photo_id) DESC, p.sort_order, p.id LIMIT 1) AS cover_key
     FROM galleries g ORDER BY g.id DESC`
  ).all();
  return json({ galleries: results });
}

async function createGallery(request, env) {
  const b = await request.json().catch(() => ({}));
  const title = String(b.title || '').trim().slice(0, 120);
  if (!title) return json({ error: 'Title is required' }, 400);
  const message = String(b.message || '').trim().slice(0, 1000) || null;
  const date = String(b.event_date || '').trim().slice(0, 20) || null;

  for (let i = 0; i < 5; i++) {
    const slug = makeSlug();
    try {
      const res = await env.DB.prepare(
        'INSERT INTO galleries (title, slug, message, event_date) VALUES (?, ?, ?, ?)'
      )
        .bind(title, slug, message, date)
        .run();
      return json({ id: res.meta.last_row_id, slug });
    } catch (e) {
      if (!String(e).includes('UNIQUE')) throw e;
    }
  }
  return json({ error: 'Could not make a unique link, try again' }, 500);
}

async function getGallery(env, id) {
  const g = await env.DB.prepare(
    'SELECT id, title, slug, message, event_date, cover_photo_id FROM galleries WHERE id = ?'
  )
    .bind(id)
    .first();
  if (!g) return json({ error: 'Gallery not found' }, 404);
  const { results } = await env.DB.prepare(
    'SELECT id, type, file_key, thumb_key, original_name, width, height, size, sort_order FROM photos WHERE gallery_id = ? ORDER BY sort_order, id'
  )
    .bind(id)
    .all();
  return json({ gallery: g, photos: results.map(photoOut) });
}

async function updateGallery(request, env, id) {
  const b = await request.json().catch(() => ({}));
  const sets = [];
  const vals = [];
  if ('title' in b) {
    const t = String(b.title || '').trim().slice(0, 120);
    if (!t) return json({ error: 'Title is required' }, 400);
    sets.push('title = ?');
    vals.push(t);
  }
  if ('message' in b) {
    sets.push('message = ?');
    vals.push(String(b.message || '').trim().slice(0, 1000) || null);
  }
  if ('event_date' in b) {
    sets.push('event_date = ?');
    vals.push(String(b.event_date || '').trim().slice(0, 20) || null);
  }
  if ('cover_photo_id' in b) {
    if (b.cover_photo_id) {
      const ok = await env.DB.prepare('SELECT id FROM photos WHERE id = ? AND gallery_id = ?')
        .bind(Number(b.cover_photo_id), id)
        .first();
      if (!ok) return json({ error: 'That photo is not in this gallery' }, 400);
      sets.push('cover_photo_id = ?');
      vals.push(Number(b.cover_photo_id));
    } else {
      sets.push('cover_photo_id = NULL');
    }
  }
  if (!sets.length) return json({ error: 'Nothing to update' }, 400);
  await env.DB.prepare(`UPDATE galleries SET ${sets.join(', ')} WHERE id = ?`)
    .bind(...vals, id)
    .run();
  return json({ ok: true });
}

async function deleteGallery(env, id) {
  const { results } = await env.DB.prepare(
    'SELECT file_key, thumb_key FROM photos WHERE gallery_id = ?'
  )
    .bind(id)
    .all();
  const keys = results.flatMap((r) => [r.file_key, r.thumb_key]).filter(Boolean);
  for (let i = 0; i < keys.length; i += 500) {
    await env.MEDIA.delete(keys.slice(i, i + 500));
  }
  await env.DB.batch([
    env.DB.prepare('DELETE FROM photos WHERE gallery_id = ?').bind(id),
    env.DB.prepare('DELETE FROM galleries WHERE id = ?').bind(id),
  ]);
  return json({ ok: true });
}

// Body of the request is the raw file. Info comes in the query string.
async function addPhoto(request, env, galleryId, url) {
  const g = await env.DB.prepare('SELECT id FROM galleries WHERE id = ?').bind(galleryId).first();
  if (!g) return json({ error: 'Gallery not found' }, 404);

  const type = url.searchParams.get('type') === 'video' ? 'video' : 'image';
  const contentType = request.headers.get('Content-Type') || '';
  if (!contentType.startsWith(type + '/')) {
    return json({ error: 'File type does not match' }, 400);
  }
  const length = Number(request.headers.get('Content-Length') || 0);
  if (!length) return json({ error: 'Could not read the file size' }, 411);
  if (length > MAX_UPLOAD) return json({ error: 'File is larger than 100 MB' }, 413);

  const key = `g/${galleryId}/${crypto.randomUUID()}.${extFor(contentType, type)}`;
  await env.MEDIA.put(key, request.body, { httpMetadata: { contentType } });

  const name = (url.searchParams.get('name') || 'file').slice(0, 200);
  const res = await env.DB.prepare(
    `INSERT INTO photos (gallery_id, type, file_key, original_name, width, height, size, sort_order)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      galleryId,
      type,
      key,
      name,
      cleanInt(url.searchParams.get('w')),
      cleanInt(url.searchParams.get('h')),
      length,
      cleanInt(url.searchParams.get('o'))
    )
    .run();
  return json({ id: res.meta.last_row_id });
}

async function putThumb(request, env, photoId) {
  const p = await env.DB.prepare('SELECT id, file_key FROM photos WHERE id = ?')
    .bind(photoId)
    .first();
  if (!p) return json({ error: 'Photo not found' }, 404);
  const length = Number(request.headers.get('Content-Length') || 0);
  if (!length) return json({ error: 'Could not read the file size' }, 411);
  if (length > MAX_THUMB) return json({ error: 'Thumbnail is too large' }, 413);

  const thumbKey = p.file_key.replace(/\.[^.]+$/, '') + '_t.jpg';
  await env.MEDIA.put(thumbKey, request.body, { httpMetadata: { contentType: 'image/jpeg' } });
  await env.DB.prepare('UPDATE photos SET thumb_key = ? WHERE id = ?').bind(thumbKey, photoId).run();
  return json({ ok: true });
}

async function deletePhoto(env, photoId) {
  const p = await env.DB.prepare('SELECT file_key, thumb_key FROM photos WHERE id = ?')
    .bind(photoId)
    .first();
  if (!p) return json({ error: 'Photo not found' }, 404);
  await env.MEDIA.delete([p.file_key, p.thumb_key].filter(Boolean));
  await env.DB.batch([
    env.DB.prepare('UPDATE galleries SET cover_photo_id = NULL WHERE cover_photo_id = ?').bind(photoId),
    env.DB.prepare('DELETE FROM photos WHERE id = ?').bind(photoId),
  ]);
  return json({ ok: true });
}

// Delete many files in one request (the admin page sends up to 200 at a time)
async function deletePhotos(request, env) {
  const b = await request.json().catch(() => ({}));
  const ids = [...new Set((Array.isArray(b.ids) ? b.ids : []).map(Number).filter((n) => Number.isInteger(n) && n > 0))].slice(0, 300);
  if (!ids.length) return json({ error: 'No files selected' }, 400);

  const keys = [];
  const statements = [];
  // D1 allows about 100 values per query, so work in chunks of 90
  for (let i = 0; i < ids.length; i += 90) {
    const chunk = ids.slice(i, i + 90);
    const marks = chunk.map(() => '?').join(',');
    const { results } = await env.DB.prepare(
      `SELECT file_key, thumb_key FROM photos WHERE id IN (${marks})`
    )
      .bind(...chunk)
      .all();
    for (const r of results) keys.push(r.file_key, r.thumb_key);
    statements.push(
      env.DB.prepare(`UPDATE galleries SET cover_photo_id = NULL WHERE cover_photo_id IN (${marks})`).bind(...chunk)
    );
    statements.push(env.DB.prepare(`DELETE FROM photos WHERE id IN (${marks})`).bind(...chunk));
  }
  const clean = keys.filter(Boolean);
  if (clean.length) await env.MEDIA.delete(clean);
  await env.DB.batch(statements);
  return json({ ok: true, deleted: ids.length });
}

// ---------- Google Drive import ----------
// The Worker talks to Google with the API key (a secret called GOOGLE_API_KEY),
// so the key never reaches the browser. Folders must be shared as "Anyone with the link".

const DRIVE = 'https://www.googleapis.com/drive/v3/files';
const isDriveId = (s) => /^[A-Za-z0-9_-]{10,100}$/.test(s || '');

function driveFail(status, data) {
  const msg = String((data && data.error && data.error.message) || '').slice(0, 140);
  let text;
  if (status === 404) text = 'Not found. Check the link, and that the folder is shared as "Anyone with the link".';
  else if (status === 403) text = 'Google refused the request. ' + msg;
  else if (status === 400) text = 'Google did not accept the request. ' + msg;
  else if (status === 429) text = 'Google says too many requests, trying again in a moment.';
  else text = 'Google Drive error ' + status;
  const out = [404, 429].includes(status) ? status : status >= 500 ? 502 : 400;
  return json({ error: text }, out);
}

// One page of one folder per request (the admin page loops, so we stay under the subrequest limit)
async function driveList(env, url) {
  if (!env.GOOGLE_API_KEY) return json({ error: 'GOOGLE_API_KEY is not set on the Worker yet' }, 500);
  const folder = url.searchParams.get('folder');
  if (!isDriveId(folder)) return json({ error: 'That does not look like a Drive folder link' }, 400);

  const params = new URLSearchParams({
    q: `'${folder}' in parents and trashed = false`,
    fields: 'nextPageToken,files(id,name,mimeType,size)',
    pageSize: '1000',
    supportsAllDrives: 'true',
    includeItemsFromAllDrives: 'true',
    key: env.GOOGLE_API_KEY,
  });
  const token = url.searchParams.get('pageToken');
  if (token) params.set('pageToken', token);

  const res = await fetch(`${DRIVE}?${params}`);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) return driveFail(res.status, data);

  const files = [];
  const folders = [];
  for (const f of data.files || []) {
    if (f.mimeType === 'application/vnd.google-apps.folder') folders.push(f.id);
    else files.push({ id: f.id, name: f.name, type: f.mimeType, size: Number(f.size || 0) });
  }
  return json({ files, folders, next: data.nextPageToken || null });
}

// Streams one file from Drive to the admin page
async function driveFile(env, url) {
  if (!env.GOOGLE_API_KEY) return json({ error: 'GOOGLE_API_KEY is not set on the Worker yet' }, 500);
  const id = url.searchParams.get('id');
  if (!isDriveId(id)) return json({ error: 'Bad file id' }, 400);

  const res = await fetch(`${DRIVE}/${id}?alt=media&supportsAllDrives=true&key=${encodeURIComponent(env.GOOGLE_API_KEY)}`);
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    return driveFail(res.status, data);
  }
  const headers = new Headers();
  headers.set('Content-Type', res.headers.get('Content-Type') || 'application/octet-stream');
  const len = res.headers.get('Content-Length');
  if (len && !res.headers.get('Content-Encoding')) headers.set('Content-Length', len);
  headers.set('Cache-Control', 'no-store');
  return new Response(res.body, { headers });
}

// ---------- gallery page with link preview tags ----------

const escAttr = (s) =>
  String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');

// Serves gallery.html, and adds title, description and cover picture tags
// so WhatsApp and other apps show a nice preview when the link is shared.
async function galleryPage(env, url, slug) {
  const page = await env.ASSETS.fetch(new Request(url.origin + '/gallery'));
  const g = await env.DB.prepare(
    'SELECT id, title, message, cover_photo_id FROM galleries WHERE slug = ?'
  )
    .bind(slug)
    .first();

  if (!g) {
    const r = new Response(page.body, page);
    r.headers.set('X-Robots-Tag', 'noindex, nofollow');
    return r;
  }

  const cover = await env.DB.prepare(
    `SELECT file_key, thumb_key FROM photos
     WHERE gallery_id = ? AND (thumb_key IS NOT NULL OR type = 'image')
     ORDER BY (id = ?) DESC, sort_order, id LIMIT 1`
  )
    .bind(g.id, g.cover_photo_id || 0)
    .first();

  // The small thumbnail is used on purpose: WhatsApp skips big preview pictures
  const imgKey = cover ? cover.thumb_key || cover.file_key : null;
  const desc = (g.message || 'Tap to see the photos and videos.').replace(/\s+/g, ' ').slice(0, 160);

  const tags = [
    ['og:type', 'website'],
    ['og:title', g.title],
    ['og:description', desc],
    ['og:url', url.origin + '/g/' + slug],
  ];
  if (imgKey) tags.push(['og:image', url.origin + '/media/' + imgKey]);
  let meta = tags.map(([k, v]) => `<meta property="${k}" content="${escAttr(v)}">`).join('');
  meta += `<meta name="twitter:card" content="${imgKey ? 'summary_large_image' : 'summary'}">`;

  const out = new HTMLRewriter()
    .on('title', { element(el) { el.setInnerContent(g.title); } })
    .on('head', { element(el) { el.append(meta, { html: true }); } })
    .transform(page);

  const res = new Response(out.body, out);
  res.headers.set('X-Robots-Tag', 'noindex, nofollow');
  return res;
}

// ---------- router ----------

async function api(request, env, url, path, method) {
  let m;

  if (path === '/api/login' && method === 'POST') return login(request, env);
  if (path === '/api/logout' && method === 'POST') {
    return json({ ok: true }, 200, {
      'Set-Cookie': `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`,
    });
  }
  if ((m = path.match(/^\/api\/g\/([a-z0-9]+)$/)) && method === 'GET') {
    return publicGallery(env, m[1]);
  }

  // Everything below is admin only
  if (!(await isAdmin(request, env))) return json({ error: 'Not logged in' }, 401);

  if (path === '/api/admin/galleries') {
    if (method === 'GET') return listGalleries(env);
    if (method === 'POST') return createGallery(request, env);
  }
  if ((m = path.match(/^\/api\/admin\/galleries\/(\d+)$/))) {
    const id = Number(m[1]);
    if (method === 'GET') return getGallery(env, id);
    if (method === 'PUT') return updateGallery(request, env, id);
    if (method === 'DELETE') return deleteGallery(env, id);
  }
  if ((m = path.match(/^\/api\/admin\/galleries\/(\d+)\/photos$/)) && method === 'POST') {
    return addPhoto(request, env, Number(m[1]), url);
  }
  if (path === '/api/admin/drive/list' && method === 'GET') return driveList(env, url);
  if (path === '/api/admin/drive/file' && method === 'GET') return driveFile(env, url);
  if (path === '/api/admin/photos/delete' && method === 'POST') return deletePhotos(request, env);
  if ((m = path.match(/^\/api\/admin\/photos\/(\d+)$/)) && method === 'DELETE') {
    return deletePhoto(env, Number(m[1]));
  }
  if ((m = path.match(/^\/api\/admin\/photos\/(\d+)\/thumb$/)) && method === 'PUT') {
    return putThumb(request, env, Number(m[1]));
  }
  return json({ error: 'Not found' }, 404);
}

async function route(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (path.startsWith('/media/')) {
    return serveMedia(request, env, decodeURIComponent(path.slice(7)));
  }
  if (path.startsWith('/download/')) return download(env, path.slice(10));
  if (path.startsWith('/api/')) return api(request, env, url, path, method);

  // Pages
  if (path === '/admin' || path === '/admin/') {
    return env.ASSETS.fetch(new Request(url.origin + '/admin'));
  }
  const gm = path.match(/^\/g\/([a-z0-9]+)\/?$/);
  if (gm) return galleryPage(env, url, gm[1]);
  if (path === '/') return new Response('Gallery', { status: 200 });

  // Static files (css, js, images in the public folder)
  return env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env) {
    try {
      return await route(request, env);
    } catch (err) {
      console.error(err);
      return json({ error: 'Server error' }, 500);
    }
  },
};