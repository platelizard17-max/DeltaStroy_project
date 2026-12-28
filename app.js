const { join } = require('node:path');
const { homedir } = require('node:os');
const { existsSync } = require('node:fs');
const { randomBytes } = require('node:crypto');

const directory = join(homedir(), '.delta-crm');
const settings = join(directory, 'settings.env');
if (existsSync(settings)) process.loadEnvFile(settings);
else process.env.CRM_PASSWORD = randomBytes(32).toString('hex');

process.env.CRM_DB_PATH = join(directory, 'requests.sqlite');
delete process.env.CRM_LOCAL_HTTP;
import('./server.mjs');
