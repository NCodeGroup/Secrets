#!/usr/bin/env node
// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

// Checks that the site's API map, docs/site/_components/data/api-map.json, has an entry for every public type of every
// package and for nothing else. The public types are the lines of each src/<package>/PublicAPI.Shipped.txt and
// PublicAPI.Unshipped.txt that declare a type: a line with no " -> " that is no C# 14 extension block
// (".extension("), less each type a "*REMOVED*" line of PublicAPI.Unshipped.txt removes.
// Each type is in the `api` of exactly one entry, whose `package` is the package that declares it, and each name an
// entry lists is such a type.
// Prints "API map: FAILED." and each problem and exits 1, or prints how many types it checked and exits 0.
// build/gate.ps1 runs it.
//
//   node build/check-api-map.mjs [--root <folder>]
//
// --root names the repository to check, the folder above this file's build/ folder by default.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

let root = dirname(dirname(fileURLToPath(import.meta.url)));
const args = process.argv.slice(2);
for (let index = 0; index < args.length; index++) {
  if (args[index] === '--root' && args[index + 1] !== undefined) {
    root = resolve(args[index + 1]);
    index++;
  } else {
    console.error(`Unknown argument ${args[index]}: the only option is --root <folder>.`);
    process.exit(2);
  }
}

const fail = (problems) => {
  console.log('API map: FAILED.');
  for (const problem of problems) console.log(`API map: ${problem}`);
  process.exit(1);
};

// Each public type's name, as its package's PublicAPI.Shipped.txt or PublicAPI.Unshipped.txt writes it, and the
// package that declares it: the shipped types, then the unshipped ones, less each type a "*REMOVED*" line removes.
const packages = new Map();
const sourceFolder = join(root, 'src');
for (const folder of readdirSync(sourceFolder, { withFileTypes: true })) {
  if (!folder.isDirectory()) continue;
  for (const fileName of ['PublicAPI.Shipped.txt', 'PublicAPI.Unshipped.txt']) {
    const file = join(sourceFolder, folder.name, fileName);
    if (!existsSync(file)) continue;
    for (const text of readFileSync(file, 'utf8').split(/\r?\n/)) {
      let line = text.trim();
      const removed = line.startsWith('*REMOVED*');
      if (removed) line = line.slice('*REMOVED*'.length);
      if (line === '' || line.startsWith('#')) continue;
      if (line.includes(' -> ') || line.includes('.extension(')) continue;
      if (removed) packages.delete(line);
      else packages.set(line, folder.name);
    }
  }
}

const mapFile = join(root, 'docs', 'site', '_components', 'data', 'api-map.json');
if (!existsSync(mapFile)) fail(['docs/site/_components/data/api-map.json does not exist']);
// Without a byte order mark, which some Windows editors write and JSON.parse refuses.
const map = JSON.parse(readFileSync(mapFile, 'utf8').replace(/^\uFEFF/, ''));

const problems = [];
// The ids of the entries that list each name, in the order the entries come.
const listers = new Map();
for (const entry of map.entries ?? []) {
  const names = entry.api ?? [];
  if (names.length === 0) problems.push(`entry "${entry.id}" lists no public type in its api`);
  for (const name of names) {
    if (!listers.has(name)) listers.set(name, []);
    listers.get(name).push(entry.id);
    const owner = packages.get(name);
    if (owner === undefined)
      problems.push(`entry "${entry.id}" lists ${name}, which no src/*/PublicAPI.*.txt declares as a type`);
    else if (entry.package !== owner)
      problems.push(`entry "${entry.id}" names the package ${entry.package} for ${name}, which ${owner} declares`);
  }
}
for (const [name, owner] of packages) {
  const ids = listers.get(name);
  if (ids === undefined) problems.push(`no entry lists ${name}, a public type of ${owner}`);
  else if (ids.length > 1) problems.push(`${name} is listed by ${ids.length} entries: ${ids.join(', ')}`);
}

if (problems.length > 0) fail(problems);
const packageCount = new Set(packages.values()).size;
console.log(`API map: each of the ${packages.size} public types of ${packageCount} packages has one entry.`);
