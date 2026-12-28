import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { readFileSync, mkdirSync } from 'node:fs';
import { createServer } from 'node:http';
import { isIP } from 'node:net';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import nodemailer from 'nodemailer';

const page = readFileSync(new URL('./DeltaStroyProekt.html', import.meta.url));
const requestsPaused = page.includes('data-requests-status="paused"') || page.includes('data-consent-status="draft"');
const consentVersion = page.toString('utf8').match(/name="consentVersion" value="(\d{4}-\d{2}-\d{2})"/)?.[1];
const siteScript = readFileSync(new URL('./site.js', import.meta.url));
const publicLogoTypes = new Map([
  ['/deltastroy-logo.png', 'image/png'],
  ['/partner-center.png', 'image/png'],
  ['/partner-ventera.png', 'image/png'],
  ['/placeholder.svg', 'image/svg+xml'],
  ['/partner-veza.svg', 'image/svg+xml'],
]);
const coverPaths = new Set([...page.toString('utf8').matchAll(/src="\/?(covers\/[\w-]+\.webp)"/g)].map(match => `/${match[1]}`));
const publicImageHeaders = { 'Cache-Control': 'public, max-age=86400' };
const fontPaths = new Set([
  '/open-sans-cyrillic-400-normal.woff2',
  '/open-sans-cyrillic-700-normal.woff2',
  '/open-sans-latin-400-normal.woff2',
  '/open-sans-latin-700-normal.woff2',
  '/playfair-display-cyrillic-700-normal.woff2',
  '/playfair-display-latin-700-normal.woff2',
  '/poppins-latin-400-normal.woff2',
  '/poppins-latin-700-normal.woff2',
]);
const password = process.env.CRM_PASSWORD;
if (!password || password.length < 16) {
  throw new Error('Задайте CRM_PASSWORD длиной от 16 символов.');
}

const replyAddress = process.env.CRM_REPLY_ADDRESS || 'contact@example.org';
const replyAttachmentLimit = 17 * 1024 * 1024;
const smtpPassword = process.env.CRM_SMTP_PASSWORD;
const mailer = smtpPassword && process.env.CRM_REPLY_ADDRESS ? nodemailer.createTransport({
  host: 'smtp.gmail.com',
  port: 465,
  secure: true,
  auth: { user: replyAddress, pass: smtpPassword },
  connectionTimeout: 10_000,
  greetingTimeout: 10_000,
  socketTimeout: 20_000,
}) : null;

const credentials = new Map([['admin', digest(password)]]);
const usedPasswords = new Set([password]);
for (const username of ['staff1', 'staff2', 'staff3']) {
  const staffPassword = process.env[`CRM_${username.toUpperCase()}_PASSWORD`];
  if (!staffPassword) continue;
  if (staffPassword.length < 16 || usedPasswords.has(staffPassword)) {
    throw new Error(`Пароль ${username} должен быть уникальным и содержать от 16 символов.`);
  }
  credentials.set(username, digest(staffPassword));
  usedPasswords.add(staffPassword);
}
const sessions = new Map();
const sessionLifetime = 8 * 60 * 60;
const loginWindow = 60_000;
const loginAttempts = new Map();
const maxTrackedLoginSources = 4096;
const trustedProxy = process.env.CRM_TRUSTED_PROXY_IP;
if (trustedProxy && !isIP(trustedProxy)) throw new Error('Укажите IP-адрес в CRM_TRUSTED_PROXY_IP.');
const localHttp = process.env.CRM_LOCAL_HTTP === '1';
const sessionCookie = localHttp ? 'crm_session' : '__Host-crm_session';

function loginSource(request) {
  const peer = request.socket.remoteAddress?.replace(/^::ffff:/, '');
  if (trustedProxy && peer === trustedProxy) {
    const forwarded = request.headers['x-forwarded-for']?.split(',').at(-1)?.trim().replace(/^::ffff:/, '');
    if (forwarded && isIP(forwarded)) return forwarded;
  }
  return peer ?? '';
}

function cookie(token, maxAge) {
  const secure = localHttp ? '' : '; Secure';
  return `${sessionCookie}=${token}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Strict${secure}`;
}
const databasePath = resolve(process.env.CRM_DB_PATH ?? 'data/requests.sqlite');
mkdirSync(dirname(databasePath), { recursive: true });
const database = new DatabaseSync(databasePath);
database.exec(`
  PRAGMA foreign_keys = ON;
  PRAGMA secure_delete = ON;
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY,
    request_key TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    phone TEXT NOT NULL,
    email TEXT NOT NULL,
    task TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'in_progress', 'closed')),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
  );
  CREATE TABLE IF NOT EXISTS attachments (
    id INTEGER PRIMARY KEY,
    request_id INTEGER NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    contents BLOB NOT NULL
  );
  CREATE INDEX IF NOT EXISTS attachments_by_request ON attachments(request_id);
  CREATE TABLE IF NOT EXISTS crm_password_dates (
    username TEXT PRIMARY KEY,
    changed_at INTEGER NOT NULL,
    salt TEXT,
    password_hash TEXT
  );
`);

const requestColumns = new Set(database.prepare('PRAGMA table_info(requests)').all().map(column => column.name));
if (!requestColumns.has('note')) {
  database.exec("ALTER TABLE requests ADD COLUMN note TEXT NOT NULL DEFAULT ''");
}
if (!requestColumns.has('consent_version')) {
  database.exec('ALTER TABLE requests ADD COLUMN consent_version TEXT');
}
database.function('lower_text', { deterministic: true }, value => value.toLowerCase());
const startPasswordSchedule = database.prepare(
  'INSERT OR IGNORE INTO crm_password_dates (username, changed_at) VALUES (?, ?)',
);
const findPasswordRecord = database.prepare(
  'SELECT changed_at, salt, password_hash FROM crm_password_dates WHERE username = ?',
);
const storeNewPassword = database.prepare(
  'UPDATE crm_password_dates SET changed_at = ?, salt = ?, password_hash = ? WHERE username = ? AND changed_at = ?',
);
const passwordDates = new Map();
for (const username of credentials.keys()) {
  const variable = username === 'admin' ? 'CRM_PASSWORD_CHANGED_AT' : `CRM_${username.toUpperCase()}_PASSWORD_CHANGED_AT`;
  const value = process.env[variable]?.trim();
  if (!value) continue;
  const date = new Date(`${value}T00:00:00Z`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || !Number.isFinite(+date) ||
      date.toISOString().slice(0, 10) !== value || +date > Date.now()) {
    console.warn(`${variable}: укажите действительную дату в формате ГГГГ-ММ-ДД.`);
    continue;
  }
  passwordDates.set(username, +date);
}

function currentPasswordRecord(username) {
  const record = findPasswordRecord.get(username);
  const adminReset = passwordDates.get(username);
  if (adminReset !== undefined && (!record || adminReset > record.changed_at)) {
    return { changed_at: adminReset, salt: null, password_hash: null };
  }
  return record;
}

function passwordMatches(username, candidate, record = currentPasswordRecord(username)) {
  const expected = credentials.get(username);
  if (!expected) return false;
  if (!record?.password_hash) return timingSafeEqual(digest(candidate), expected);
  if (Buffer.byteLength(candidate) > 256) return false;
  return timingSafeEqual(scryptSync(candidate, record.salt, 64), Buffer.from(record.password_hash, 'hex'));
}

function passwordChangeDue(record, now) {
  const changedAt = record.changed_at;
  const due = new Date(changedAt);
  const day = due.getUTCDate();
  due.setUTCDate(1);
  due.setUTCMonth(due.getUTCMonth() + 3);
  const lastDay = new Date(Date.UTC(due.getUTCFullYear(), due.getUTCMonth() + 1, 0)).getUTCDate();
  due.setUTCDate(Math.min(day, lastDay));
  return now >= +due;
}

const statuses = new Map([
  ['new', 'Новая'],
  ['in_progress', 'В работе'],
  ['closed', 'Закрыта'],
]);
const fileLimit = 10 * 1024 * 1024;
const totalLimit = 20 * 1024 * 1024;
const requestLimit = totalLimit + 128 * 1024;
const extensions = /\.(pdf|dwg|doc|docx|xls|xlsx|zip)$/i;
const pageSize = 25;
const insertRequest = database.prepare(`
  INSERT INTO requests (request_key, name, phone, email, task, consent_version)
  VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(request_key) DO NOTHING
`);
const insertAttachment = database.prepare(
  'INSERT INTO attachments (request_id, filename, contents) VALUES (?, ?, ?)',
);
const requestFilter = `WHERE (? = '' OR status = ?)
  AND (? = '' OR instr(lower_text(name || ' ' || phone || ' ' || email || ' ' || task || ' ' || note || ' ' || id), ?) > 0)`;
const listRequests = database.prepare(`SELECT * FROM requests ${requestFilter} ORDER BY id DESC LIMIT ? OFFSET ?`);
const countRequests = database.prepare(`SELECT COUNT(*) AS total FROM requests ${requestFilter}`);
const statusTotals = database.prepare('SELECT status, COUNT(*) AS total FROM requests GROUP BY status');
const listAttachments = database.prepare('SELECT id, filename FROM attachments WHERE request_id = ?');
const findAttachment = database.prepare('SELECT filename, contents FROM attachments WHERE id = ?');
const updateStatus = database.prepare('UPDATE requests SET status = ?, note = ? WHERE id = ?');
const findReplyRecipient = database.prepare('SELECT id, email, request_key FROM requests WHERE id = ?');
const deleteRequest = database.prepare('DELETE FROM requests WHERE id = ? AND request_key = ?');

database.exec(`CREATE TABLE IF NOT EXISTS posts (
  id INTEGER PRIMARY KEY, day TEXT NOT NULL, topic TEXT NOT NULL,
  title TEXT NOT NULL, intro TEXT NOT NULL, body TEXT NOT NULL,
  project TEXT DEFAULT '', published INTEGER NOT NULL, revision INTEGER DEFAULT 1
)`);
const topics = ['Новости', 'Статьи', 'Инженерный разбор', 'Рабочий процесс', 'Технологии', 'Полезное', 'Интересное'];
const initialPosts = [["2026-12-18", "Новости", "Завершён капремонт школы № 40 в Перми", "Проектные решения реализованы в полном объёме. По итогам работ администрация школы направила команде благодарственное письмо.", "Команда подготовила рабочую документацию для капитального ремонта. В портфолио собраны фотографии школы и благодарственное письмо администрации.", "#perm-school-40"], ["2026-11-26", "Инженерный разбор", "Инженерные системы арт-квартала «Притяжение»", "Для переговорной зоны на четвёртом этаже разработали инженерные решения и увязали их с архитектурой и дизайн-проектом.", "В переговорной расположение инженерных коммуникаций зависело от планировки и отделки. В карточке проекта можно посмотреть, как выглядит помещение после завершения работ.", "#prityazhenie"]];
const seedPost = database.prepare('INSERT OR IGNORE INTO posts(id,day,topic,title,intro,body,project,published) VALUES(?,?,?,?,?,?,?,1)');
initialPosts.forEach((post, index) => seedPost.run(index + 1, ...post));
const publicPosts = database.prepare('SELECT * FROM posts WHERE published=1 ORDER BY day DESC, id DESC');

function publicPage() {
  const rows = publicPosts.all().map(post => {
    const topic = escapeHtml(post.topic);
    const link = post.project ? `\n<a href="${escapeHtml(post.project)}">Смотреть проект →</a>` : '';
    return `<details data-topic="${topic}">
      <summary><small><time datetime="${post.day}">${post.day}</time><b>${topic}</b></small>
      <span><strong>${escapeHtml(post.title)}</strong>${escapeHtml(post.intro)}</span></summary>
      <div class="feed-body">${escapeHtml(post.body)}${link}</div></details>`;
  });
  return page.toString().replace(/<!-- publications -->[\s\S]*?<!-- end publications -->/, () => rows.join('\n'));
}

async function managePosts(request, response, url, session) {
  if (request.method === 'POST') {
    const fields = new URLSearchParams((await readBody(request, 400000)).toString());
    if (!timingSafeEqual(digest(fields.get('csrf') ?? ''), digest(session.csrf))) {
      throw new RequestError(403, 'Обновите страницу и повторите попытку.');
    }
    const [day, topic, title, intro, body] = ['day','topic','title','intro','body'].map(key => fields.get(key)?.trim() ?? '');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || !Number.isFinite(Date.parse(day)) ||
        new Date(day).toISOString().slice(0,10) !== day || !topics.includes(topic) ||
        !title || title.length > 200 || !intro || intro.length > 500 || !body || body.length > 30000) {
      throw new RequestError(400, 'Проверьте дату, рубрику и текст публикации.');
    }
    const values = [day, topic, title, intro, body, Number(fields.get('action') === 'publish')];
    const id = fields.get('id');
    if (id) {
      const result = database.prepare('UPDATE posts SET day=?,topic=?,title=?,intro=?,body=?,published=?,revision=revision+1 WHERE id=? AND revision=?')
        .run(...values, id, fields.get('revision'));
      if (!result.changes) throw new RequestError(409, 'Материал уже изменён. Откройте свежую версию.');
    } else {
      database.prepare('INSERT INTO posts(day,topic,title,intro,body,published) VALUES(?,?,?,?,?,?)').run(...values);
    }
    return send(response, 303, '', undefined, { Location: '/crm/posts?saved=1' });
  }
  if (request.method !== 'GET') return send(response, 405, '');
  const posts = database.prepare('SELECT * FROM posts ORDER BY day DESC,id DESC').all();
  const post = posts.find(item => String(item.id) === url.searchParams.get('edit')) ?? {};
  const value = key => escapeHtml(post[key] ?? '');
  const options = topics.map(name => `<option ${name === post.topic ? 'selected' : ''}>${name}</option>`).join('');
  const list = posts.map(item => `<p>${item.day} · ${item.published ? 'На сайте' : 'Черновик'} · <a href="?edit=${item.id}">${escapeHtml(item.title)}</a></p>`).join('');
  return send(response, 200, `<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="robots" content="noindex">
    <meta name="viewport" content="width=device-width,initial-scale=1"><title>Публикации · CRM</title>
    <style>body{max-width:760px;margin:32px auto;padding:0 18px;font:16px/1.5 system-ui;background:#f6f3ef;color:#291e20;overflow-wrap:anywhere}
    a{color:#731f24}label{display:grid;margin:14px 0}input,textarea,select,button{font:inherit;padding:10px;border:1px solid #ccbaba;border-radius:6px;min-width:0}
    button{cursor:pointer;margin:4px 0}button[value=publish]{color:white;background:#731f24}</style>
    <a href="/crm">← Заявки</a> · <a href="/#news">Лента на сайте</a> · <a href="/crm/posts">Новая публикация</a>
    <h1>${post.id ? 'Редактирование' : 'Новая публикация'}</h1>
    ${url.searchParams.has('saved') ? '<p role="status">Материал сохранён.</p>' : ''}
    <form method="post" action="/crm/posts">
    <input type="hidden" name="csrf" value="${session.csrf}"><input type="hidden" name="id" value="${value('id')}">
    <input type="hidden" name="revision" value="${value('revision')}">
    <label>Дата публикации<input type="date" name="day" required value="${value('day')}"></label>
    <label>Рубрика<select name="topic">${options}</select></label>
    <label>Заголовок<input name="title" maxlength="200" required value="${value('title')}"></label>
    <label>Анонс<textarea name="intro" rows="3" maxlength="500" required>${value('intro')}</textarea></label>
    <label>Полный текст после анонса<textarea name="body" rows="12" maxlength="30000" required>${value('body')}</textarea></label>
    <button name="action" value="publish">${post.published ? 'Обновить на сайте' : 'Опубликовать'}</button>
    <button name="action" value="draft">${post.published ? 'Снять с сайта и сохранить в черновиках' : 'Сохранить черновик'}</button>
    </form><h2>Все материалы</h2>${list}</html>`, 'text/html; charset=utf-8', crmPageHeaders);
}

function digest(value) {
  return createHash('sha256').update(value).digest();
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, char => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[char]);
}

class RequestError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function send(response, status, body, type = 'text/plain; charset=utf-8', headers = {}) {
  response.writeHead(status, {
    'Content-Type': type,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    ...headers,
  });
  response.end(body);
}

function sendJson(response, status, body) {
  send(response, status, JSON.stringify(body), 'application/json; charset=utf-8');
}

async function readBody(request, limit) {
  const tooLarge = () => new RequestError(413, 'Суммарный размер вложений превышает лимит.');
  if (Number(request.headers['content-length']) > limit) {
    request.resume();
    throw tooLarge();
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > limit) {
      request.resume();
      throw tooLarge();
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

const requestAttempts = new Map();
const requestWindow = 60_000;
const maxRequestsPerWindow = 12;
const maxRequestSources = 4096;

function limitRequestSubmissions(request, response) {
  const now = Date.now();
  for (const [source, attempts] of requestAttempts) {
    if (attempts.expires > now) break;
    requestAttempts.delete(source);
  }
  const source = loginSource(request);
  const attempts = requestAttempts.get(source);
  if (attempts) {
    if (attempts.count >= maxRequestsPerWindow) {
      const retryAfter = String(Math.ceil((attempts.expires - now) / 1000));
      send(response, 429, JSON.stringify({ error: 'Слишком много отправок. Попробуйте немного позже.' }),
        'application/json; charset=utf-8', { 'Retry-After': retryAfter });
      return false;
    }
    attempts.count++;
  } else {
    if (requestAttempts.size >= maxRequestSources) requestAttempts.delete(requestAttempts.keys().next().value);
    requestAttempts.set(source, { count: 1, expires: now + requestWindow });
  }
  return true;
}

async function acceptRequest(request, response) {
  if (requestsPaused || !consentVersion) {
    throw new RequestError(503, 'Форма временно недоступна.');
  }

  const contentType = request.headers['content-type'] ?? '';
  if (!/^multipart\/form-data;/i.test(contentType)) {
    throw new RequestError(415, 'Обращение нужно отправить через форму сайта.');
  }
  const body = await readBody(request, requestLimit);
  let data;
  try {
    data = await new Response(body, { headers: { 'Content-Type': contentType } }).formData();
  } catch {
    throw new RequestError(400, 'Не удалось прочитать форму заявки.');
  }

  const field = key => typeof data.get(key) === 'string' ? data.get(key).trim() : '';
  if (field('company_website')) {
    throw new RequestError(400, 'Не удалось отправить заявку. Обновите страницу и попробуйте ещё раз.');
  }

  if (field('consent') !== 'yes') {
    throw new RequestError(400, 'Подтвердите согласие на обработку персональных данных.');
  }
  if (field('consentVersion') !== consentVersion) {
    throw new RequestError(400, 'Обновите страницу и подтвердите актуальную редакцию согласия.');
  }
  const requestId = field('requestId');
  const name = field('name');
  const phone = field('phone');
  const email = field('email');
  const task = field('task');
  if (!/^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/i.test(requestId)) {
    throw new RequestError(400, 'Обновите страницу и отправьте заявку ещё раз.');
  }
  if (!name || name.length > 200 || !task || task.length > 3000) {
    throw new RequestError(400, 'Заполните имя или название организации и опишите задачу.');
  }
  if ((!phone && !email) || phone.length > 60 || email.length > 254 ||
      (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))) {
    throw new RequestError(400, 'Укажите телефон или корректный email.');
  }

  const files = data.getAll('files').filter(file => file instanceof File && file.name !== '');
  if (files.length > 5 || files.some(file => file.size > fileLimit) ||
      files.reduce((total, file) => total + file.size, 0) > totalLimit) {
    throw new RequestError(413, 'Уменьшите количество или размер вложений.');
  }
  if (files.some(file => file.name.length > 200 || !extensions.test(file.name))) {
    throw new RequestError(400, 'Выберите PDF, DWG, DOC, DOCX, XLS, XLSX или ZIP.');
  }
  const attachments = await Promise.all(files.map(async file => ({
    filename: file.name,
    contents: new Uint8Array(await file.arrayBuffer()),
  })));

  let createdId;
  database.exec('BEGIN IMMEDIATE');
  try {
    const result = insertRequest.run(requestId, name, phone, email, task, consentVersion);
    if (result.changes) {
      createdId = result.lastInsertRowid;
      for (const file of attachments) {
        insertAttachment.run(result.lastInsertRowid, file.filename, file.contents);
      }
    }
    database.exec('COMMIT');
  } catch (error) {
    database.exec('ROLLBACK');
    throw error;
  }
  sendJson(response, createdId !== undefined ? 201 : 200, { ok: true });
  if (mailer && createdId !== undefined) {
    void mailer.sendMail({
      from: { name: 'ДельтаСтройПроект', address: replyAddress },
      to: { address: replyAddress },
      subject: `Новая заявка № ${createdId}`,
      text: `На сайте появилась новая заявка № ${createdId}. Открыть CRM: https://example.org/crm`,
    }).catch(() => {
      console.error(`Не удалось отправить уведомление о заявке № ${createdId}`);
    });
  }
}

function filters(params) {
  const status = params.get('filter') ?? '';
  return {
    currentPage: pageNumber(params.get('page')),
    filter: statuses.has(status) ? status : '',
    query: (params.get('q') ?? '').trim().slice(0, 120),
  };
}

function crmUrl(currentPage, filter, query) {
  return '/crm?' + new URLSearchParams({ page: String(currentPage), filter, q: query });
}

function dashboard({ currentPage, filter, query }, csrf, canDelete, passwordDue, passwordMessage = '') {
  const displayDate = new Intl.DateTimeFormat('ru-RU', {
    dateStyle: 'medium',
    timeStyle: 'short',
    timeZone: 'Europe/Moscow',
  });
  const search = query.toLowerCase();
  const args = [filter, filter, search, search];
  const { total } = countRequests.get(...args);
  const pages = Math.max(1, Math.ceil(total / pageSize));
  currentPage = Math.min(currentPage, pages);
  const requests = listRequests.all(...args, pageSize, (currentPage - 1) * pageSize);
  const totals = new Map(statusTotals.all().map(row => [row.status, row.total]));
  const summary = [...statuses].map(([key, label]) =>
    `<a href="${escapeHtml(crmUrl(1, key, query))}">${label} <strong>${totals.get(key) ?? 0}</strong></a>`).join('');
  const filterOptions = [...statuses].map(([key, label]) =>
    `<option value="${key}"${filter === key ? ' selected' : ''}>${label}</option>`).join('');
  const cards = requests.map(item => {
    const options = [...statuses].map(([key, label]) =>
      `<option value="${key}"${item.status === key ? ' selected' : ''}>${label}</option>`).join('');
    const files = listAttachments.all(item.id).map(file =>
      `<li>${escapeHtml(file.filename)} · <a href="/crm/attachments/${file.id}" download aria-label="Скачать ${escapeHtml(file.filename)}">Скачать</a></li>`).join('');
    const contacts = [
      item.phone && `<div>Телефон: ${escapeHtml(item.phone)}</div>`,
      item.email && `<div>Email: <a href="/crm/requests/${item.id}/reply">${escapeHtml(item.email)}</a></div>`,
    ].filter(Boolean).join('');
    return `<article>
      <div class="meta">№ ${item.id} · ${displayDate.format(new Date(item.created_at))} МСК</div>
      <div class="meta">Редакция согласия: ${item.consent_version ? escapeHtml(item.consent_version) : 'нет записи'}</div>
      <h2>${escapeHtml(item.name)}</h2>${contacts}
      <p class="task">${escapeHtml(item.task)}</p>
      ${files ? `<h3>Вложения</h3><ul>${files}</ul>` : ''}
      <form method="post" action="/crm/requests/${item.id}/status">
        <input type="hidden" name="csrf" value="${csrf}">
        <input type="hidden" name="page" value="${currentPage}">
        <input type="hidden" name="filter" value="${escapeHtml(filter)}">
        <input type="hidden" name="q" value="${escapeHtml(query)}">
        <label class="note">Заметка администратора
          <textarea name="note" maxlength="2000" rows="3">${escapeHtml(item.note)}</textarea>
        </label>
        <label>Статус заявки
          <select name="status">${options}</select>
        </label>
        <button type="submit">Сохранить</button>
      </form>
      ${canDelete ? `<details class="delete-request">
        <summary>Удалить заявку</summary>
        <p>Заявка № ${item.id}, заметка и вложения будут удалены без возможности восстановления в CRM.</p>
        <form method="post" action="/crm/requests/${item.id}/delete">
          <input type="hidden" name="csrf" value="${csrf}">
          <input type="hidden" name="requestKey" value="${escapeHtml(item.request_key)}">
          <input type="hidden" name="page" value="${currentPage}">
          <input type="hidden" name="filter" value="${escapeHtml(filter)}">
          <input type="hidden" name="q" value="${escapeHtml(query)}">
          <label><input type="checkbox" name="confirm" value="yes" required> Подтверждаю удаление</label>
          <button type="submit">Удалить безвозвратно</button>
        </form>
      </details>` : ''}
    </article>`;
  }).join('');
  const previous = currentPage > 1 ? `<a href="${escapeHtml(crmUrl(currentPage - 1, filter, query))}">← Назад</a>` : '';
  const next = currentPage < pages ? `<a href="${escapeHtml(crmUrl(currentPage + 1, filter, query))}">Дальше →</a>` : '';
  return `<!doctype html><html lang="ru"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex"><title>Заявки | ДельтаСтройПроект</title>
    <style>
      *{box-sizing:border-box}
      body{margin:0;background:#f6f3ef;color:#291e20;font:16px/1.5 system-ui,sans-serif}
      header{background:#2d0c10;color:white;padding:24px 0}
      main,.crm-header{padding-inline:clamp(16px,3vw,40px)}
      .crm-header{display:flex;align-items:flex-start;justify-content:space-between;gap:12px}
      h1{margin:0;font:700 clamp(1.8rem,6vw,2.8rem) Georgia,serif}
      h2,h3,p{margin:0}
      main{padding-block:24px}
      article{background:white;border:1px solid #e9dfdc;border-radius:12px;padding:20px;margin-bottom:16px;overflow-wrap:anywhere}
      .meta{color:#67585b;font-size:.9rem}
      .task{white-space:pre-wrap;margin-block:12px}
      a{color:#731f24}
      nav,form{display:flex;gap:12px;flex-wrap:wrap}
      form{align-items:end;margin-top:14px}
      label{display:grid;gap:4px}
      input,textarea,select,button{font:inherit;min-height:44px;border-radius:6px;padding:8px 12px}
      input,textarea,select{border:1px solid #bcabaa;background:white;color:inherit}
      textarea{width:100%;resize:vertical}
      .note{width:100%}
      .delete-request{margin-top:16px}
      .delete-request summary{cursor:pointer;color:#731f24}
      .delete-request p{margin-top:8px}
      .delete-request label{display:flex;align-items:center;gap:8px}
      .delete-request input[type=checkbox]{min-height:auto}
      .delete-request form{align-items:center}
      .password-reminder{padding:12px 16px;background:#fff1d7;border:1px solid #b58736;border-radius:6px}
      .filters{margin-bottom:16px}
      .search{flex:1;min-width:min(100%,15rem)}
      .summary{margin-block:14px}
      .summary a{padding:8px 12px;background:white;border-radius:6px}
      .summary strong{margin-left:4px}
      .crm-header form{margin:0;flex:none}
      button{border:0;background:#731f24;color:white;cursor:pointer}
    </style></head>
    <body><header><div class="crm-header"><div><h1>Заявки</h1>${canDelete ? '<a style="color:inherit" href="/crm/posts">Новости и статьи</a>' : 'ДельтаСтройПроект'}</div>
      <form method="post" action="/crm/logout"><input type="hidden" name="csrf" value="${csrf}"><button>Выйти</button></form>
    </div></header>
    <main>${passwordDue ? `<section class="password-reminder" aria-labelledby="password-title">
      <h2 id="password-title">Пора установить новый пароль</h2>
      <p>С последней смены прошло три месяца. Используйте уникальный пароль длиной от 16 символов.</p>
      ${passwordMessage ? `<p role="alert">${escapeHtml(passwordMessage)}</p>` : ''}
      <form method="post" action="/crm/password">
        <input type="hidden" name="csrf" value="${csrf}">
        <label>Текущий пароль<input name="current" type="password" autocomplete="current-password" required></label>
        <label>Новый пароль<input name="newPassword" type="password" autocomplete="new-password" minlength="16" maxlength="256" required></label>
        <label>Повторите новый пароль<input name="repeat" type="password" autocomplete="new-password" minlength="16" maxlength="256" required></label>
        <button type="submit">Обновить пароль</button>
      </form></section>` : ''}<nav class="summary" aria-label="Заявки по статусам">${summary}</nav>
    <form class="filters" action="/crm" method="get">
      <label class="search">Поиск по заявкам<input type="search" name="q" maxlength="120" value="${escapeHtml(query)}" placeholder="Имя, контакт, номер или текст"></label>
      <label>Статус<select name="filter"><option value="">Все статусы</option>${filterOptions}</select></label>
      <button>Найти</button><a href="/crm">Сбросить</a>
    </form>
    <p class="meta">Найдено заявок — ${total}</p>
    ${cards || (filter || query ? '<p>По заданным условиям заявок нет.</p>' : '<p>Заявок пока нет.</p>')}${previous || next ? `<nav aria-label="Страницы заявок">${previous}${next}</nav>` : ''}
    </main></body></html>`;
}

function pageNumber(value) {
  const number = Number(value);
  return Number.isSafeInteger(number) && number > 0 && number <= 100000 ? number : 1;
}

const crmPageHeaders = {
  'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};

function loginPage(response, status = 200, message = '') {
  return send(response, status, `<!doctype html><html lang="ru"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex"><title>Вход в CRM</title>
    <style>
      *{box-sizing:border-box}body{background:#f6f3ef;color:#291e20;font:16px/1.5 system-ui,sans-serif;margin:0;padding:24px}
      main{max-width:420px;margin:12vh auto 0;background:#fff;border:1px solid #e9dfdc;border-radius:12px;padding:24px}
      h1{margin-top:0;font:700 2rem Georgia,serif}label{display:grid;gap:4px;margin-bottom:12px}
      input,button{font:inherit;padding:10px;border-radius:6px}input{border:1px solid #bcabaa;width:100%}
      button{border:0;background:#731f24;color:white;cursor:pointer}p{color:#731f24}
    </style></head><body><main><h1>Вход в CRM</h1>
    ${message ? `<p role="alert">${escapeHtml(message)}</p>` : ''}
    <form method="post" action="/crm/login">
      <label>Логин<input name="username" autocomplete="username" maxlength="80" required></label>
      <label>Пароль<input type="password" name="password" autocomplete="current-password" maxlength="512" required></label>
      <button>Войти</button>
    </form></main></body></html>`, 'text/html; charset=utf-8', crmPageHeaders);
}

function replyPage(response, status, item, csrf, { message = '', subject, body = '', sent = false } = {}) {
  const title = `Ответ по заявке № ${item.id}`;
  subject ??= `${title} от компании «ДельтаСтройПроект»`;
  return send(response, status, `<!doctype html><html lang="ru"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">
    <title>${title}</title>
    <style>
      *{box-sizing:border-box}body{margin:0;background:#f6f3ef;color:#291e20;font:16px/1.5 system-ui,sans-serif;padding:clamp(16px,3vw,40px)}
      main{max-width:760px;margin:auto;background:#fff;border:1px solid #e9dfdc;border-radius:12px;padding:clamp(16px,4vw,30px)}
      h1{font:700 clamp(1.6rem,5vw,2.4rem) Georgia,serif;margin:12px 0 20px}
      label{display:grid;gap:4px;margin:12px 0}a{color:#731f24}input,textarea,button{font:inherit;padding:10px;border-radius:6px}
      input,textarea{width:100%;border:1px solid #bcabaa}input[readonly]{background:#f6f3ef}
      textarea{resize:vertical}button{border:0;background:#731f24;color:white;cursor:pointer}button:disabled{opacity:.55;cursor:default}
    </style></head><body><main><a href="/crm">← К заявкам</a><h1>${title}</h1>
    ${message ? `<p role="${sent ? 'status' : 'alert'}">${escapeHtml(message)}</p>` : ''}
    ${sent ? '' : `<form method="post" enctype="multipart/form-data" action="/crm/requests/${item.id}/reply">
      <input type="hidden" name="csrf" value="${csrf}">
      <input type="hidden" name="requestKey" value="${escapeHtml(item.request_key)}">
      <label>Отправитель<input value="${replyAddress}" readonly></label>
      <label>Получатель<input value="${escapeHtml(item.email)}" readonly></label>
      <label>Тема<input name="subject" value="${escapeHtml(subject)}" maxlength="200" required></label>
      <label>Сообщение<textarea name="message" rows="9" maxlength="10000" required>${escapeHtml(body)}</textarea></label>
      <label>Вложения<input type="file" name="attachments" multiple aria-describedby="reply-attachments-help"></label>
      <p id="reply-attachments-help">До 10 файлов, до 17 МБ суммарно. Почтовый сервис может отклонять отдельные типы файлов.</p>
      ${mailer ? '' : '<p>Отправка станет доступна после подключения почты компании.</p>'}
      <button${mailer ? '' : ' disabled'}>Отправить письмо</button>
    </form>`}
    </main></body></html>`, 'text/html; charset=utf-8', crmPageHeaders);
}

async function sendReply(response, request, item, session, token) {
  const contentType = request.headers['content-type'] ?? '';
  if (!/^multipart\/form-data;/i.test(contentType)) {
    throw new RequestError(415, 'Отправьте письмо через форму ответа в CRM.');
  }
  const payload = await readBody(request, replyAttachmentLimit + 256 * 1024);
  let fields;
  try {
    fields = await new Response(payload, { headers: { 'Content-Type': contentType } }).formData();
  } catch {
    throw new RequestError(400, 'Не удалось прочитать письмо.');
  }
  if (!timingSafeEqual(digest(String(fields.get('csrf') ?? '')), digest(session.csrf))) {
    throw new RequestError(403, 'Обновите CRM и попробуйте ещё раз.');
  }
  if (sessions.get(token) !== session || session.expires <= Date.now()) {
    throw new RequestError(401, 'Войдите в CRM.');
  }
  const current = findReplyRecipient.get(item.id);
  if (!current || current.request_key !== fields.get('requestKey')) {
    throw new RequestError(404, 'Заявка не найдена.');
  }

  const subject = String(fields.get('subject') ?? '').trim();
  const body = String(fields.get('message') ?? '').trim();
  const files = fields.getAll('attachments').filter(file => file instanceof File && file.name);
  if (!subject || subject.length > 200 || /[\r\n]/.test(subject) || !body || body.length > 10000) {
    return replyPage(response, 400, current, session.csrf, { subject, body, message: 'Проверьте тему и текст письма.' });
  }
  if (files.length > 10 || files.reduce((total, file) => total + file.size, 0) > replyAttachmentLimit) {
    return replyPage(response, 413, current, session.csrf, { subject, body, message: 'Выберите заново до 10 файлов общим размером до 17 МБ.' });
  }
  if (!mailer) return replyPage(response, 503, current, session.csrf, { subject, body });
  if (session.sendingReply) throw new RequestError(409, 'Дождитесь завершения отправки письма.');
  session.sendingReply = true;
  try {
    await mailer.sendMail({
      from: { name: 'ДельтаСтройПроект', address: replyAddress },
      to: { address: current.email },
      subject,
      text: body,
      attachments: await Promise.all(files.map(async file => ({
        filename: file.name,
        content: Buffer.from(await file.arrayBuffer()),
      }))),
    });
  } catch {
    return replyPage(response, 502, current, session.csrf, { subject, body, message: 'Почтовый сервер не подтвердил отправку. Текст письма сохранён в форме. Вложения нужно выбрать заново.' });
  } finally {
    session.sendingReply = false;
  }
  session.lastReply = current.request_key;
  return send(response, 303, '', undefined, { Location: `/crm/requests/${current.id}/reply?sent=1` });
}

async function handleCrm(request, response, url) {
  const now = Date.now();
  const token = (request.headers.cookie ?? '').split(/;\s*/).find(part => part.startsWith(sessionCookie + '='))?.slice(sessionCookie.length + 1);
  const session = sessions.get(token);
  if (session && session.expires <= now) sessions.delete(token);
  const activePassword = session && currentPasswordRecord(session.username);
  const signedIn = session && session.expires > now && activePassword?.changed_at === session.passwordChangedAt;

  if (request.method === 'POST' && url.pathname === '/crm/login') {
    if (request.headers['sec-fetch-site'] === 'cross-site') throw new RequestError(403, 'Откройте страницу CRM и войдите.');
    const fields = new URLSearchParams((await readBody(request, 4096)).toString());
    const loginTime = Date.now();
    const username = fields.get('username');
    const expected = credentials.get(username);
    const source = loginSource(request);
    const key = JSON.stringify([source, expected ? username : null]);
    const attempts = loginAttempts.get(key);
    const activeAttempts = attempts?.expires > loginTime ? attempts : null;
    if (activeAttempts?.count >= 8) {
      return loginPage(response, 429, 'Слишком много попыток. Попробуйте через минуту.');
    }
    if (!expected || !passwordMatches(username, fields.get('password') ?? '')) {
      if (activeAttempts) {
        activeAttempts.count++;
      } else {
        loginAttempts.delete(key);
        if (loginAttempts.size >= maxTrackedLoginSources) loginAttempts.delete(loginAttempts.keys().next().value);
        loginAttempts.set(key, { count: 1, expires: loginTime + loginWindow });
      }
      return loginPage(response, 401, 'Проверьте логин и пароль.');
    }
    loginAttempts.delete(key);
    if (signedIn) sessions.delete(token);
    for (const [key, entry] of sessions) {
      if (entry.expires <= now) sessions.delete(key);
    }
    if (sessions.size >= 50) sessions.delete(sessions.keys().next().value);
    const newToken = randomBytes(32).toString('hex');
    startPasswordSchedule.run(username, passwordDates.get(username) ?? now);
    sessions.set(newToken, {
      username, csrf: randomBytes(32).toString('hex'), expires: now + sessionLifetime * 1000,
      passwordChangedAt: currentPasswordRecord(username).changed_at,
    });
    return send(response, 303, '', undefined, { Location: '/crm', 'Set-Cookie': cookie(newToken, sessionLifetime) });
  }

  if (!signedIn) {
    if (request.method === 'GET' && ['/crm', '/crm/'].includes(url.pathname)) return loginPage(response, 200, url.searchParams.get('password') === 'updated' ? 'Пароль обновлён. Войдите с новым паролем.' : '');
    return send(response, 401, 'Войдите в CRM.');
  }

  if (url.pathname === '/crm/posts') {
    if (session.username !== 'admin') throw new RequestError(403, 'Редактор доступен администратору.');
    return managePosts(request, response, url, session);
  }
  const showDashboard = (status = 200, passwordMessage = '') => send(response, status,
    dashboard(filters(url.searchParams), session.csrf, session.username === 'admin',
      passwordChangeDue(activePassword, now), passwordMessage),
    'text/html; charset=utf-8', crmPageHeaders);

  if (request.method === 'GET' && ['/crm', '/crm/'].includes(url.pathname)) return showDashboard();

  if (request.method === 'POST' && url.pathname === '/crm/password') {
    const fields = new URLSearchParams((await readBody(request, 4096)).toString());
    if (!timingSafeEqual(digest(fields.get('csrf') ?? ''), digest(session.csrf))) {
      throw new RequestError(403, 'Обновите CRM и попробуйте ещё раз.');
    }
    const stored = findPasswordRecord.get(session.username);
    const record = currentPasswordRecord(session.username);
    if (sessions.get(token) !== session || session.expires <= Date.now() ||
        record.changed_at !== session.passwordChangedAt) {
      throw new RequestError(401, 'Войдите в CRM.');
    }
    if (!passwordChangeDue(record, Date.now())) throw new RequestError(403, 'Срок смены пароля ещё не наступил.');
    if ((session.passwordErrors ?? 0) >= 5) return showDashboard(429, 'Выйдите и войдите снова.');
    const next = fields.get('newPassword') ?? '';
    if (next.length < 16 || Buffer.byteLength(next) > 256 || next !== fields.get('repeat')) {
      return showDashboard(400, 'Укажите новый пароль от 16 символов и повторите его.');
    }
    if (!passwordMatches(session.username, fields.get('current') ?? '', record)) {
      session.passwordErrors = (session.passwordErrors ?? 0) + 1;
      return showDashboard(400, 'Текущий пароль введён неверно.');
    }
    if (passwordMatches(session.username, next, record) ||
        timingSafeEqual(digest(next), credentials.get(session.username))) {
      return showDashboard(400, 'Выберите пароль, который отличается от текущего и начального.');
    }
    const salt = randomBytes(16).toString('hex');
    const hash = scryptSync(next, salt, 64).toString('hex');
    const updated = storeNewPassword.run(Date.now(), salt, hash, session.username, stored.changed_at);
    if (!updated.changes) throw new RequestError(409, 'Пароль уже изменился. Войдите снова.');
    for (const [key, entry] of sessions) {
      if (entry.username === session.username) sessions.delete(key);
    }
    return send(response, 303, '', undefined, { Location: '/crm?password=updated', 'Set-Cookie': cookie('', 0) });
  }

  const reply = /^\/crm\/requests\/(\d{1,15})\/reply$/.exec(url.pathname);
  if (reply && ['GET', 'POST'].includes(request.method)) {
    const item = findReplyRecipient.get(Number(reply[1]));
    if (!item || !/^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(item.email)) {
      return send(response, 404, 'В заявке нет адреса для ответа.');
    }
    if (request.method === 'POST') return await sendReply(response, request, item, session, token);
    const sent = url.searchParams.get('sent') === '1' && session.lastReply === item.request_key;
    return replyPage(response, 200, item, session.csrf, { sent, message: sent ? 'Письмо отправлено.' : '' });
  }

  const download = /^\/crm\/attachments\/(\d{1,15})$/.exec(url.pathname);
  if (request.method === 'GET' && download) {
    const file = findAttachment.get(Number(download[1]));
    if (!file) return send(response, 404, 'Файл не найден.');
    const filename = encodeURIComponent(file.filename).replace(/['()*]/g,
      char => `%${char.charCodeAt(0).toString(16)}`);
    return send(response, 200, file.contents, 'application/octet-stream', {
      'Content-Disposition': `attachment; filename*=UTF-8''${filename}`,
    });
  }

  const change = /^\/crm\/requests\/(\d{1,15})\/(status|delete)$/.exec(url.pathname);
  const logout = url.pathname === '/crm/logout';
  if (request.method === 'POST' && (change || logout)) {
    const fields = new URLSearchParams((await readBody(request, 32 * 1024)).toString());
    if (!timingSafeEqual(digest(fields.get('csrf') ?? ''), digest(session.csrf))) {
      throw new RequestError(403, 'Обновите CRM и попробуйте ещё раз.');
    }
    if (logout) {
      sessions.delete(token);
      return send(response, 303, '', undefined, { Location: '/crm', 'Set-Cookie': cookie('', 0) });
    }
    if (sessions.get(token) !== session || session.expires <= Date.now()) throw new RequestError(401, 'Войдите в CRM.');
    const { currentPage, filter, query } = filters(fields);
    const redirect = { Location: crmUrl(currentPage, filter, query) };
    if (change[2] === 'delete') {
      if (session.username !== 'admin') throw new RequestError(403, 'Удалять заявки может только администратор.');
      if (fields.get('confirm') !== 'yes') throw new RequestError(400, 'Подтвердите удаление заявки.');
      const result = deleteRequest.run(Number(change[1]), fields.get('requestKey') ?? '');
      if (!result.changes) return send(response, 404, 'Заявка не найдена.');
      database.exec('PRAGMA wal_checkpoint(TRUNCATE)');
      return send(response, 303, '', undefined, redirect);
    }
    const status = fields.get('status');
    if (!statuses.has(status)) throw new RequestError(400, 'Неизвестный статус заявки.');
    const note = fields.get('note') ?? '';
    if (note.length > 2000) throw new RequestError(400, 'Заметка должна быть не длиннее 2000 символов.');
    const result = updateStatus.run(status, note, Number(change[1]));
    if (!result.changes) return send(response, 404, 'Заявка не найдена.');
    return send(response, 303, '', undefined, redirect);
  }
  return send(response, 404, 'Страница не найдена.');
}

const server = createServer(async (request, response) => {
  let url;
  try {
    url = new URL(request.url, 'http://localhost');
    if (request.method === 'GET' && url.pathname === '/robots.txt') {
      return send(response, 200, 'User-agent: *\nDisallow: /crm\nDisallow: /api/\nSitemap: https://example.org/sitemap.xml\n');
    }
    if (request.method === 'GET' && url.pathname === '/sitemap.xml') {
      return send(response, 200, '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.org/</loc></url></urlset>', 'application/xml');
    }
    if (request.method === 'GET' && ['/', '/DeltaStroyProekt.html'].includes(url.pathname)) {
      return send(response, 200, publicPage(), 'text/html; charset=utf-8');
    }
    if (request.method === 'GET' && url.pathname === '/privacy-policy.pdf') {
      const policy = readFileSync(new URL('./privacy-policy.pdf', import.meta.url));
      return send(response, 200, policy, 'application/pdf');
    }
    if (request.method === 'GET' && coverPaths.has(url.pathname)) {
      const cover = readFileSync(new URL('.' + url.pathname, import.meta.url));
      return send(response, 200, cover, 'image/webp', publicImageHeaders);
    }
    if (request.method === 'GET' && publicLogoTypes.has(url.pathname)) {
      const logo = readFileSync(new URL('.' + url.pathname, import.meta.url));
      return send(response, 200, logo, publicLogoTypes.get(url.pathname), {
        'Content-Security-Policy': "default-src 'none'; sandbox",
      });
    }
    if (request.method === 'GET' && fontPaths.has(url.pathname)) {
      const font = readFileSync(new URL('.' + url.pathname, import.meta.url));
      return send(response, 200, font, 'font/woff2');
    }
    if (request.method === 'GET' && url.pathname === '/site.js') {
      return send(response, 200, siteScript, 'text/javascript; charset=utf-8');
    }
    if (request.method === 'GET' && /^\/(?:mgu-(?:main-building|853[134568]|8544|855[23])|market-(?:cover|facade|evening|pavilions|gallery|diploma|site-view|food-hall|archive-facade)|nasledniki-(?:cover|bakery|garage|lounge|exhibit|map|rescue)|ice-team-(?:cover|[1-4])|riga-parking-(?:cover|facade|area)|prince-chef-(?:cover|230[1236789])|church-site-4[03467]|prityazhenie-(?:facade(?:-night)?|meeting-room|terrace-(?:dining|garden)|terraces|interior|lift-1[0247]|completed-(?:facade|lift))|spask-(?:building|arch|aerial|facade|windows|courtyard)|riga-mall(?:-1[13579])?|perm-school-40-(?:cover|details|letter)|kushva-school-(?:6|letter)|magnitogorskgazstroy-building|kolpino-library-(?:0[1-9]|1[0-6])|khinkali-wine(?:-(?:44|49|51|site|ceiling|duct|entrance|lighting|window|seating|hall|private-room|terrace))?|clinic-43-(?:building|electrical)|omut-(?:17|19|2[0-57])|sbercity-(?:4[58]|59)|lkm-lab|ski-base-visualization|jaguar-fitness)\.jpg$/.test(url.pathname)) {
      const photo = readFileSync(new URL('.' + url.pathname, import.meta.url));
      return send(response, 200, photo, 'image/jpeg', publicImageHeaders);
    }
    if (request.method === 'POST' && url.pathname === '/api/requests') {
      if (!limitRequestSubmissions(request, response)) return;
      return await acceptRequest(request, response);
    }
    if (url.pathname === '/crm' || url.pathname.startsWith('/crm/')) {
      return await handleCrm(request, response, url);
    }
    return send(response, 404, 'Страница не найдена.');
  } catch (error) {
    const status = error instanceof RequestError ? error.status : 500;
    if (status === 500) console.error(error);
    const message = status === 500 ? 'Сервис временно недоступен. Попробуйте ещё раз.' : error.message;
    if (url?.pathname === '/api/requests') return sendJson(response, status, { error: message });
    return send(response, status, message);
  }
});

const host = process.env.HOST ?? '127.0.0.1';
if (localHttp && !['127.0.0.1', '::1'].includes(host)) {
  throw new Error('CRM_LOCAL_HTTP доступен только на локальном адресе.');
}

server.listen(Number(process.env.PORT ?? 3000), host, () => {
  console.log(`Сайт запущен. Порт: ${server.address().port}. CRM: /crm`);
});
