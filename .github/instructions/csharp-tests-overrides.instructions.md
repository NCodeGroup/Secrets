---
description: This project's overrides of the C# rules for its test projects
applyTo: "**/*.Tests/**/*.cs"
---

# C# Test Overrides

These rules are this project's own, and `AGENTS.md` lists this file under its Instructions. They override `.github/instructions/csharp.instructions.md` and `.github/instructions/csharp-tests.instructions.md`, which template updates replace, for the test projects' code, and they live here so a review that loads instruction files by their `applyTo` reads them with those files.

## Nested Calls

Test code may nest a call in an assertion or an argument list, outside the site samples under `tests/NCode.Secrets.Tests/Site/`: `.editorconfig` turns `NCS0006` off under `tests/` (ADR-1594 decision 1), so `csharp.instructions.md`'s "Don't nest a call inside another call's arguments" binds the code outside `tests/` alone, and the site samples, which follow it as `AGENTS.md`'s Conventions say. This overrides that bullet, which names no exception for tests, and the template's update replaces `csharp.instructions.md` with no scope in it. `./.template/Test-NestedCalls.ps1` names the nested calls of any C# file, so a call it names in test code outside the site samples needs no fix.

## CngKeyStoreTests

`CngKeyStoreTests` in `tests/NCode.Secrets.KeyRing.Tests` creates persisted keys in the current user's Microsoft Software Key Storage Provider, each under a name unique to the test instance, and deletes them when the test ends: the key ring provider opens a key by its name, so only a persisted key reaches it, and a hosted runner isn't promised a TPM (ADR-1710 decision 11). This overrides `csharp-tests.instructions.md`'s rule that a test writes nothing outside its own temporary state, for that class alone.

The class runs the key ring provider through the resolver against that key store rather than testing one type, so it is named for its key store, as ADR-1710 decision 11 calls such tests key store tests. This overrides `csharp-tests.instructions.md`'s rule that a test file is named after the type under test, for that class alone.
