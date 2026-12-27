// Bundle local assets so the result works offline, including from file://.
import { readFileSync as read, writeFileSync as write } from 'node:fs';
import { createHash } from 'node:crypto';

const source = path => read(new URL(path, import.meta.url), 'utf8').trimEnd();
const demo = JSON.stringify(source('samples/login-events-training.csv')).replaceAll('<', '\\u003c');
const js = ["'use strict';", source('src/core.js'), 'const SAMPLE = ' + demo + ';', source('src/ui.js')].join('\n');
const digest = createHash('sha256').update(js).digest('base64');
const html = source('src/page.html')
  .replace('@@HASH@@', () => digest)
  .replace('@@CSS@@', () => source('src/style.css'))
  .replace('@@SCRIPT@@', () => js);
write(new URL('LoginWatch.html', import.meta.url), html + '\n');
