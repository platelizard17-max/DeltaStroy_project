import { randomUUID } from 'node:crypto';
import { chmodSync, mkdirSync, readdirSync, renameSync, statSync, unlinkSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { backup, DatabaseSync } from 'node:sqlite';

const args = process.argv.slice(2);
if (args.length !== 1 || !['--check', '--backup', '--apply'].includes(args[0])) {
  throw new Error('Укажите --check, --backup или --apply.');
}

process.umask(0o077);
const databasePath = resolve(process.env.CRM_DB_PATH ?? join(homedir(), '.delta-crm', 'requests.sqlite'));
const backupDirectory = join(dirname(databasePath), 'backups');
const apply = args[0] === '--apply';
const day = 86_400_000;
const now = new Date();
const requestCutoff = new Date(now.getTime() - 30 * day).toISOString().replace(/\.\d{3}Z$/, 'Z');
const backupCutoff = now.getTime() - 60 * day;
if (!statSync(databasePath).isFile()) throw new Error('База CRM не найдена.');
const db = new DatabaseSync(databasePath, { readOnly: !apply });
const expired = "julianday(created_at) <= julianday(?)";
const backupName = /^crm-\d{4}-\d{2}-\d{2}\.sqlite$/;

async function saveBackup(replace = false) {
  mkdirSync(backupDirectory, { recursive: true, mode: 0o700 });
  const name = 'crm-' + now.toISOString().slice(0, 10) + '.sqlite';
  const destination = join(backupDirectory, name);
  if (!replace && statSync(destination, { throwIfNoEntry: false })?.isFile()) return destination;
  const temporary = join(backupDirectory, '.' + randomUUID() + '.tmp');
  try {
    await backup(db, temporary);
    chmodSync(temporary, 0o600);
    renameSync(temporary, destination);
  } finally {
    try { unlinkSync(temporary); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
  return destination;
}

try {
  const existingCopies = readdirSync(dirname(backupDirectory), { withFileTypes: true });
  const backupFolder = existingCopies.find(entry => entry.name === 'backups');
  if (backupFolder && !backupFolder.isDirectory()) throw new Error('Некорректный каталог копий.');
  const entries = backupFolder ? readdirSync(backupDirectory, { withFileTypes: true }) : [];
  const expiredCopies = entries.filter(entry => entry.isFile() && backupName.test(entry.name) &&
    statSync(join(backupDirectory, entry.name)).mtimeMs <= backupCutoff);

  if (args[0] === '--backup') {
    console.log(JSON.stringify({ backup: await saveBackup(true) }));
  } else if (!apply) {
    const { total } = db.prepare(`SELECT count(*) AS total FROM requests WHERE ${expired}`).get(requestCutoff);
    console.log(JSON.stringify({ expiredRequests: total, expiredBackups: expiredCopies.length }));
  } else {
    db.exec('PRAGMA busy_timeout = 10000; PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON');
    const { changes } = db.prepare(`DELETE FROM requests WHERE ${expired}`).run(requestCutoff);
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    const saved = await saveBackup();
    for (const entry of expiredCopies) unlinkSync(join(backupDirectory, entry.name));
    console.log(JSON.stringify({ removedRequests: changes, removedBackups: expiredCopies.length, backup: saved }));
  }
} finally {
  db.close();
}
