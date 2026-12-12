#!/usr/bin/env node
// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

// Checks that each readme's copy of a sample region is the region as the site shows it, so a change to a region fails
// here until its copy follows. A copy is a csharp code block of the readme whose lines are the region's, after any
// using directives and the empty line below them, as README.md's quick start has them. A region is read as the
// NCodeGroup/docs toolchain reads one for a page (its src/snippets/catalog.mjs, which renders a region as
// MarkdownSnippets does): marker lines dropped, a nested region's too, the first line's indentation removed from every
// line, runs of empty lines collapsed to one and trailing empty lines trimmed.
// Prints "Readme samples: FAILED." and each problem and exits 1, or prints how many copies it checked and exits 0.
// build/gate.ps1 runs it.
//
//   node build/check-readme-samples.mjs [--root <folder>]
//
// --root names the repository to check, the folder above this file's build/ folder by default.
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// Each readme that holds a copy of a region, the test file that marks the region and the region's key. A readme that
// copies another region gets an entry here.
const copies = [
  {
    readme: 'README.md',
    sample: 'tests/NCode.Secrets.Tests/Site/QuickStartSamples.cs',
    key: 'SitePostQuantumQuickStart',
  },
  {
    readme: 'README.md',
    sample: 'tests/NCode.Secrets.Tests/Site/LoadKeysFromConfigurationSamples.cs',
    key: 'SiteLoadConfiguredKeys',
  },
  {
    readme: 'src/NCode.Secrets/README.md',
    sample: 'tests/NCode.Secrets.Tests/Site/QuickStartSamples.cs',
    key: 'SitePostQuantumQuickStart',
  },
  {
    readme: 'src/NCode.Secrets/README.md',
    sample: 'tests/NCode.Secrets.Tests/Site/LoadKeysFromConfigurationSamples.cs',
    key: 'SiteLoadConfiguredKeys',
  },
  {
    readme: 'src/NCode.Secrets.Abstractions/README.md',
    sample: 'tests/NCode.Secrets.Tests/Site/UseKeysThroughContractsSamples.cs',
    key: 'SiteSignWithAKeyById',
  },
  {
    readme: 'src/NCode.Secrets.AwsKms/README.md',
    sample: 'tests/NCode.Secrets.AwsKms.Tests/Site/UseAwsKmsSamples.cs',
    key: 'SiteConfigureAwsKms',
  },
  {
    readme: 'src/NCode.Secrets.AzureKeyVault/README.md',
    sample: 'tests/NCode.Secrets.AzureKeyVault.Tests/Site/UseAzureKeyVaultSamples.cs',
    key: 'SiteConfigureAzureKeyVault',
  },
  {
    readme: 'src/NCode.Secrets.GoogleCloudKms/README.md',
    sample: 'tests/NCode.Secrets.GoogleCloudKms.Tests/Site/UseGoogleCloudKmsSamples.cs',
    key: 'SiteConfigureGoogleCloudKms',
  },
];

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
  console.log('Readme samples: FAILED.');
  for (const problem of problems) console.log(`Readme samples: ${problem}`);
  process.exit(1);
};

// A file's lines, without a byte order mark or line endings.
const readLines = (file) =>
  readFileSync(join(root, file), 'utf8')
    .replace(/^\uFEFF/, '')
    .split(/\r\n|\r|\n/);

const BEGIN = /^\/\/ begin-snippet: (.*)$/;
const END = /^\/\/ end-snippet$/;

// The lines of each region that `key` names in a test file's lines, without the marker lines of the regions it holds.
function regionsOf(lines, key) {
  const found = [];
  const open = [];
  for (const line of lines) {
    const trimmed = line.trim();
    const begin = BEGIN.exec(trimmed);
    if (begin) {
      open.push({ key: begin[1], lines: [] });
    } else if (END.test(trimmed)) {
      const region = open.pop();
      if (region?.key === key) found.push(region.lines);
    } else {
      for (const region of open) region.lines.push(line);
    }
  }
  return found;
}

// A region's text as a page shows it: the toolchain's render function, line for line.
function render(lines) {
  let text = '';
  let started = false;
  let padCharacter = '';
  let padLength = 0;
  let emptyRun = 0;
  for (const line of lines) {
    if (!started) {
      if (line.trim() === '') continue;
      started = true;
      if (line[0] === ' ' || line[0] === '\t') {
        padCharacter = line[0];
        while (padLength < line.length && line[padLength] === padCharacter) padLength++;
      }
    } else if (emptyRun < 2) {
      text += '\n';
    }
    let remove = 0;
    while (remove < padLength && remove < line.length && line[remove] === padCharacter) remove++;
    text += line.slice(remove);
    emptyRun = line.length === 0 ? emptyRun + 1 : 0;
  }
  return text.trimEnd();
}

const FENCE_CSHARP = /^```csharp\s*$/;
const FENCE_END = /^```\s*$/;
const USING_DIRECTIVE = /^using [\w.]+;$/;

// Each csharp code block of a readme's lines: its lines after any using directives and the empty line below them, and
// the readme's line number of the first of those lines.
function csharpBlocks(lines) {
  const blocks = [];
  let block;
  lines.forEach((line, index) => {
    if (block === undefined) {
      if (FENCE_CSHARP.test(line)) block = { line: index + 2, lines: [] };
    } else if (FENCE_END.test(line)) {
      let skip = 0;
      while (skip < block.lines.length && USING_DIRECTIVE.test(block.lines[skip])) skip++;
      if (skip > 0 && block.lines[skip] === '') skip++;
      blocks.push({ line: block.line + skip, lines: block.lines.slice(skip) });
      block = undefined;
    } else {
      block.lines.push(line);
    }
  });
  return blocks;
}

// Where the block that agrees longest with the region's first lines departs from them.
function difference(readme, blocks, expected) {
  if (blocks.length === 0) return `${readme} has no csharp code block`;
  let best = blocks[0];
  let same = -1;
  for (const block of blocks) {
    let count = 0;
    while (count < block.lines.length && count < expected.length && block.lines[count] === expected[count]) count++;
    if (count > same) {
      best = block;
      same = count;
    }
  }
  const at = `${readme}:${best.line + same}`;
  if (same === best.lines.length) return `the copy ends at ${at}, where the region goes on with "${expected[same]}"`;
  if (same === expected.length) return `${at} reads "${best.lines[same]}" after the region's last line`;
  return `${at} reads "${best.lines[same]}" where the region has "${expected[same]}"`;
}

const problems = [];
for (const { readme, sample, key } of copies) {
  if (!existsSync(join(root, sample))) {
    problems.push(`${sample}, whose region ${key} ${readme} copies, does not exist`);
    continue;
  }
  if (!existsSync(join(root, readme))) {
    problems.push(`${readme}, which copies the region ${key} of ${sample}, does not exist`);
    continue;
  }
  const regions = regionsOf(readLines(sample), key);
  if (regions.length === 0) {
    problems.push(`${sample} has no region ${key}, which ${readme} copies`);
    continue;
  }
  if (regions.length > 1) {
    problems.push(`${sample} marks the region ${key} ${regions.length} times, where a key names one region`);
    continue;
  }
  const expected = render(regions[0]).split('\n');
  const blocks = csharpBlocks(readLines(readme));
  if (blocks.some((block) => block.lines.join('\n') === expected.join('\n'))) continue;
  problems.push(
    `${readme} has no copy of the region ${key} of ${sample}: ${difference(readme, blocks, expected)}. ` +
      'Copy the region into the readme as the site shows it.',
  );
}

if (problems.length > 0) fail(problems);
console.log(`Readme samples: each of the ${copies.length} readme copies matches its region.`);
