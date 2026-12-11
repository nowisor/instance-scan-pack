#!/usr/bin/env node
// Builds tools/bundle.js, the one file a customer pastes into Scripts - Background, from the parts in this
// folder. Node, no dependency. The generated file is committed beside its sources.
//
//   node tools/bundle-src/build.mjs           write tools/bundle.js
//   node tools/bundle-src/build.mjs --check   exit 1 when the committed tools/bundle.js differs from the build
//
// The parts are pieces of one function body, joined in the order below inside the wrapper the build writes:
// none of them runs alone, and each parses on its own (ci/check-isc-fingerprints.js reads every .js file).
//   shell-*    the host: scope gate, redaction, the row reader, the recorder, the session check, the document
//   PLAN       read-plan.json, printed as an ES5 object literal (`var PLAN = ...`)
//   plan-*     the plan's values, its interpreter, the host object, and the places the plan is run from
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const TARGET = path.join(HERE, '..', 'bundle.js');
export const PLAN_FILE = 'read-plan.json';
export const PLAN = Symbol('the plan literal');
/** The header comment, outside the function. */
export const HEADER = 'shell-0-header.js';
/** The one function every other part is a piece of. The build writes these two lines; no part holds them. */
export const OPEN = '(function nowisorBundle() {\n';
export const CLOSE = '})()\n';
export const PARTS = [
  'shell-1-scope.js',
  'shell-2-redaction.js',
  'shell-3-row-reader.js',
  'shell-4-recorder.js',
  'shell-4b-unused.js',
  'shell-5-session.js',
  PLAN,
  'plan-values.js',
  'plan-interpreter.js',
  'plan-host.js',
  'plan-run-1.js',
  'shell-6-document.js',
];

/** The widest line the instance's script field is given (wi-pack-8-session.test.js holds the file to it). */
export const WIDTH = 92;

/** The indent of one level of the plan literal. */
const STEP = 2;
const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;
const quote = (s) => `'${s.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;

/** A string as one quoted piece, or as pieces joined by `+` so that no line passes the width. */
function printString(s, indent, first) {
  if (first + quote(s).length <= WIDTH) return quote(s);
  const pad = ' '.repeat(indent + 2 * STEP);
  const pieces = [];
  let rest = s;
  let room = WIDTH - first;
  while (rest.length > 0) {
    let n = Math.min(rest.length, Math.max(1, room - 2));
    while (n > 1 && quote(rest.slice(0, n)).length > room) n -= 1;
    pieces.push(quote(rest.slice(0, n)));
    rest = rest.slice(n);
    room = WIDTH - pad.length - 2;
  }
  return pieces.join(`\n${pad}+ `);
}

const key = (k) => (IDENT.test(k) ? k : quote(k));

/** A JSON value on one line, whatever its length. */
function flatOf(v) {
  if (v === null || typeof v !== 'object') return typeof v === 'string' ? quote(v) : String(v);
  if (Array.isArray(v)) return v.length === 0 ? '[]' : `[${v.map(flatOf).join(', ')}]`;
  const keys = Object.keys(v);
  return keys.length === 0 ? '{}' : `{ ${keys.map((k) => `${key(k)}: ${flatOf(v[k])}`).join(', ')} }`;
}

/** A JSON value as ES5 source. `first` is the column the value starts at on its first line. */
function print(v, indent, first) {
  if (v === null || typeof v === 'number' || typeof v === 'boolean') return String(v);
  if (typeof v === 'string') return printString(v, indent, first);
  const pad = ' '.repeat(indent + STEP);
  if (Array.isArray(v)) {
    if (v.length === 0) return '[]';
    if (first + flatOf(v).length <= WIDTH - 1) return flatOf(v);
    if (v.every((x) => typeof x === 'string' || typeof x === 'number')) {
      // short scalars: as many to a line as fit
      const lines = [];
      let line = pad;
      for (const [i, x] of v.entries()) {
        const text = print(x, indent + STEP, pad.length) + (i < v.length - 1 ? ',' : '');
        if (text.includes('\n')) { if (line.trim()) lines.push(line.trimEnd()); lines.push(pad + text); line = pad; continue; }
        if (line.length + text.length > WIDTH && line.trim()) { lines.push(line.trimEnd()); line = pad; }
        line += `${text} `;
      }
      if (line.trim()) lines.push(line.trimEnd());
      return `[\n${lines.join('\n')}\n${' '.repeat(indent)}]`;
    }
    return `[\n${v.map((x) => pad + print(x, indent + STEP, pad.length)).join(',\n')}\n${' '.repeat(indent)}]`;
  }
  const keys = Object.keys(v);
  if (keys.length === 0) return '{}';
  if (first + flatOf(v).length <= WIDTH - 1) return flatOf(v);
  // as many `key: value` pairs to a line as fit; a value that needs several lines starts its own
  const lines = [];
  let line = pad;
  for (const [i, k] of keys.entries()) {
    const comma = i < keys.length - 1 ? ',' : '';
    let text = `${key(k)}: ${print(v[k], indent + STEP, line.length + key(k).length + 2)}${comma}`;
    if (text.includes('\n') || line.length + text.length > WIDTH) {
      if (line.trim()) { lines.push(line.trimEnd()); line = pad; }
      text = `${key(k)}: ${print(v[k], indent + STEP, pad.length + key(k).length + 2)}${comma}`;
    }
    if (text.includes('\n')) { lines.push(pad + text); continue; }
    line += `${text} `;
  }
  if (line.trim()) lines.push(line.trimEnd());
  return `{\n${lines.join('\n')}\n${' '.repeat(indent)}}`;
}

/** The plan as the part of the script that declares it. */
export function planPart(plan) {
  const head = [
    '',
    '    // --- The read plan -----------------------------------------------------------',
    '    // GENERATED from tools/bundle-src/read-plan.json: every read this script',
    '    // makes and records, in order. Edit the JSON and rebuild, never this text.',
  ];
  const text = `${head.join('\n')}\n    var PLAN = ${print(plan, 4, 15)}\n`;
  const odd = text.split('\n').filter((l) => /[^\x20-\x7e]/.test(l));
  if (odd.length > 0) throw new Error(`the plan holds a character outside printable ASCII: ${JSON.stringify(odd[0])}`);
  const wide = text.split('\n').filter((l) => l.length > WIDTH);
  if (wide.length > 0) throw new Error(`the plan literal has a line over ${WIDTH} characters: ${wide[0]}`);
  return text;
}

/** The text of tools/bundle.js, from the parts as they are on disk. `read` reads one file of the folder by name. */
export function build(read = (name) => fs.readFileSync(path.join(HERE, name), 'utf8'), plan = null) {
  const head = read(HEADER);
  const body = PARTS.map((part) => (part === PLAN ? planPart(plan === null ? JSON.parse(read(PLAN_FILE)) : plan) : read(part)));
  return head + OPEN + body.join('') + CLOSE;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const text = build();
  if (process.argv.includes('--check')) {
    const committed = fs.readFileSync(TARGET, 'utf8');
    if (committed !== text) {
      process.stderr.write('tools/bundle.js differs from the build of tools/bundle-src: run node tools/bundle-src/build.mjs\n');
      process.exit(1);
    }
    process.stdout.write('tools/bundle.js equals the build\n');
  } else {
    fs.writeFileSync(TARGET, text);
    process.stdout.write(`wrote tools/bundle.js: ${Buffer.byteLength(text)} bytes, ${text.split('\n').length - 1} lines\n`);
  }
}
