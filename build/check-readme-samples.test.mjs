// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

// Tests build/check-readme-samples.mjs against fixtures: each test writes a repository of the readmes and sample
// files that the check lists to a temporary folder, changes one of them, runs the check on the folder with --root,
// reads its exit code and output, and removes the folder. A readme added to the check's list fails every test here
// until `copies` below lists it too. build/gate.ps1 runs it with Node.js's own test runner, which needs no package:
//
//   node --test build/check-readme-samples.test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const check = fileURLToPath(new URL('check-readme-samples.mjs', import.meta.url));

// Each readme that the check lists, the test file that marks the region it copies and the region's key.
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

// A test file whose region is indented and holds a run of empty lines and a nested region, which a page shows
// unindented, with one empty line and without the nested region's marker lines.
const sampleOf = (key) =>
  [
    'namespace Fixture;',
    '',
    'public class Samples',
    '{',
    '    public void Sample()',
    '    {',
    `        // begin-snippet: ${key}`,
    '        var services = new ServiceCollection();',
    '',
    '',
    `        // begin-snippet: ${key}Nested`,
    '        services.AddSecretsLibrary();',
    '        // end-snippet',
    '        // end-snippet',
    '    }',
    '}',
    '',
  ].join('\n');

// A readme whose csharp code block is that region as a page shows it, below a using directive and an empty line. Its
// line 8 is the region's last line.
const readme = [
  '# Fixture',
  '',
  '```csharp',
  'using NCode.Secrets;',
  '',
  'var services = new ServiceCollection();',
  '',
  'services.AddSecretsLibrary();',
  '```',
  '',
].join('\n');

// Writes the fixtures to a new temporary folder, lets `change` edit their map of path to text, runs the check on the
// folder and removes it. Returns the check's exit code and output.
function runCheck(change = () => {}) {
  const files = new Map();
  for (const { readme: readmeFile, sample, key } of copies) {
    files.set(readmeFile, readme);
    files.set(sample, sampleOf(key));
  }
  change(files);
  const root = mkdtempSync(join(tmpdir(), 'readme-samples-'));
  try {
    for (const [file, text] of files) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), text);
    }
    const result = spawnSync(process.execPath, [check, '--root', root], { encoding: 'utf8' });
    return { status: result.status, output: `${result.stdout}${result.stderr}` };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

// The problems a failing check prints, without its "FAILED." line.
const problemsOf = (output) =>
  output
    .split(/\r?\n/)
    .filter((line) => line.startsWith('Readme samples: ') && line !== 'Readme samples: FAILED.')
    .map((line) => line.slice('Readme samples: '.length));

test('a copy that matches its region passes', () => {
  const { status, output } = runCheck();
  assert.equal(status, 0, output);
  assert.ok(output.includes('Readme samples: each of the 8 readme copies matches its region.'), output);
});

test('a drifted copy fails, naming the readme and the line where it departs', () => {
  const { status, output } = runCheck((files) =>
    files.set(
      'src/NCode.Secrets.AwsKms/README.md',
      readme.replace('services.AddSecretsLibrary();', 'services.AddSecrets();'),
    ),
  );
  assert.equal(status, 1, output);
  assert.ok(output.includes('Readme samples: FAILED.'), output);
  assert.deepEqual(problemsOf(output), [
    'src/NCode.Secrets.AwsKms/README.md has no copy of the region SiteConfigureAwsKms of ' +
      'tests/NCode.Secrets.AwsKms.Tests/Site/UseAwsKmsSamples.cs: src/NCode.Secrets.AwsKms/README.md:8 reads ' +
      '"services.AddSecrets();" where the region has "services.AddSecretsLibrary();". ' +
      'Copy the region into the readme as the site shows it.',
  ]);
});

test('a sample file without the region fails', () => {
  const sample = 'tests/NCode.Secrets.AzureKeyVault.Tests/Site/UseAzureKeyVaultSamples.cs';
  const { status, output } = runCheck((files) => files.set(sample, sampleOf('SiteSomethingElse')));
  assert.equal(status, 1, output);
  assert.deepEqual(problemsOf(output), [
    `${sample} has no region SiteConfigureAzureKeyVault, which src/NCode.Secrets.AzureKeyVault/README.md copies`,
  ]);
});

test('a sample file that marks the region twice fails', () => {
  const sample = 'tests/NCode.Secrets.GoogleCloudKms.Tests/Site/UseGoogleCloudKmsSamples.cs';
  const twice = sampleOf('SiteConfigureGoogleCloudKms').repeat(2);
  const { status, output } = runCheck((files) => files.set(sample, twice));
  assert.equal(status, 1, output);
  assert.deepEqual(problemsOf(output), [
    `${sample} marks the region SiteConfigureGoogleCloudKms 2 times, where a key names one region`,
  ]);
});

test('a missing readme fails', () => {
  const { status, output } = runCheck((files) => files.delete('README.md'));
  assert.equal(status, 1, output);
  assert.deepEqual(problemsOf(output), [
    'README.md, which copies the region SitePostQuantumQuickStart of ' +
      'tests/NCode.Secrets.Tests/Site/QuickStartSamples.cs, does not exist',
    'README.md, which copies the region SiteLoadConfiguredKeys of ' +
      'tests/NCode.Secrets.Tests/Site/LoadKeysFromConfigurationSamples.cs, does not exist',
  ]);
});

test('a readme and a sample file with CRLF line endings pass', () => {
  const { status, output } = runCheck((files) => {
    files.set('README.md', readme.replaceAll('\n', '\r\n'));
    files.set(
      'tests/NCode.Secrets.Tests/Site/QuickStartSamples.cs',
      sampleOf('SitePostQuantumQuickStart').replaceAll('\n', '\r\n'),
    );
  });
  assert.equal(status, 0, output);
  assert.ok(output.includes('Readme samples: each of the 8 readme copies matches its region.'), output);
});
