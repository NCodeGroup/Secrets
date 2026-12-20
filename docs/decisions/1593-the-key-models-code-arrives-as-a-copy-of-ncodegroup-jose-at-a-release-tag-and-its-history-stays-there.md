# 1593. The key model's code arrives as a copy of NCodeGroup/Jose at a release tag, and its history stays there

- **Status:** Accepted
- **Date:** 2026-12-10
- **Deciders:** NCode Group

## Context

[NCodeGroup/Jose ADR-1592][jose-1592] makes the key model the product NCode.Secrets, in this repository, under the
names of its decision 1. At NCodeGroup/Jose's `v0.8.1` tag, commit `5ff15a3`, the release of NCodeGroup/Jose#85, the
key model is five projects under `src/`, `NCode.Jose.Secrets.Abstractions`, `NCode.Jose.Secrets`,
`NCode.Jose.Secrets.AwsKms`, `NCode.Jose.Secrets.AzureKeyVault` and `NCode.Jose.Secrets.GoogleCloudKms`, and their five
test projects under `tests/`; it has no benchmark, and none of its projects references a project or package of
NCode.Jose (read 2026-12-10). Both repositories are Apache-2.0, and their C# files open with
`// Copyright © NCode Group` and `// SPDX-License-Identifier: Apache-2.0`. The code cites NCodeGroup/Jose's records by
bare number. NCodeGroup/Jose took its own code from NCodeGroup/identity the same way ([NCodeGroup/Jose
ADR-1548][jose-1548]).

## Decision

**The key model's code and tests arrive as one copy of their folders at NCodeGroup/Jose's `v0.8.1` tag, under the
names of NCodeGroup/Jose ADR-1592 decision 1, and their history before it stays in NCodeGroup/Jose.**

1. **One copy at a tag.** The copy is of `v0.8.1`, whose key model holds no JSON Web Key form; its pull request names
   the tag and the commit it points to.
2. **What is copied.** The five projects with their readmes and public API files, and their test projects; the
   analyzers, banned-API lists and build guards as [ADR-1594](1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md)
   decides; and the records of decision 5.
3. **What the copy changes.** `NCode.Jose.Secrets` becomes `NCode.Secrets` in every path, project, namespace and text,
   and "the NCode.Jose key model" becomes "the NCode.Secrets key model"; the package tags name `secrets` instead of
   `jose` and `jwt`; `InternalsVisibleTo("NCode.Jose.Tests")` goes; a bare citation of a record that stays in
   NCodeGroup/Jose becomes `NCodeGroup/Jose ADR-NNNN`, and of NCodeGroup/Jose ADR-1559 becomes ADR-1594; each readme's
   links name this repository, its records and its pre-release; and each package's whole public API is in its
   `PublicAPI.Unshipped.txt`, without the `*REMOVED*` lines of NCodeGroup/Jose's releases, as a pre-release project
   keeps it ([project-template ADR-0015](project-template/0015-a-pre-release-project-describes-the-product-as-it-is.md)).
4. **History.** The history before the copy is read in NCodeGroup/Jose at `v0.8.1`, with `git log --follow`.
5. **Records.** The records that decide only the key model's code arrive the same way and keep their numbers, as
   NCodeGroup/Jose ADR-1592 decision 7 says: ADR-1540, ADR-1560, ADR-1561, ADR-1568, ADR-1569, ADR-1572, ADR-1574 to
   ADR-1579, ADR-1581, ADR-1582 and ADR-1590. In each, a link, a citation, a status line or an amends line that names a
   record staying in NCodeGroup/Jose names it as `NCodeGroup/Jose ADR-NNNN`, linked at `v0.8.1`; the rest is the tag's.
   The records that decide both products stay there and are cited from here as `NCodeGroup/Jose ADR-NNNN`, such as
   NCodeGroup/Jose ADR-1068 and NCodeGroup/Jose ADR-1118, which a key's JSON Web Key form shares, NCodeGroup/Jose
   ADR-1553, NCodeGroup/Jose ADR-1554, NCodeGroup/Jose ADR-1557 and NCodeGroup/Jose ADR-1567, which bind every package,
   and NCodeGroup/Jose ADR-1592. A moved record keeps the names and paths of the tag in its text: `NCode.Jose.Secrets`
   there is `NCode.Secrets` here, and a `src/NCode.Jose.Secrets/…` path in its References is that folder at `v0.8.1`.
   This repository's own records take numbers from 1593, above every record of NCodeGroup/Jose at the tag, so a bare
   citation the copy misses names no other record here.
   A moved record that describes a key's JSON Web Key form, such as ADR-1560 decisions 1, 2 and 7 and ADR-1561
   decision 4 with `JwkKeyType`, `TryGetByJwkKeyType` and the `jwk` import format, is the tag's text from before
   NCodeGroup/Jose ADR-1592 decisions 3 and 4 moved that form to NCode.Jose: the key model has none, and the
   status line of each such record names NCodeGroup/Jose ADR-1592 as its amendment.

## Options considered

- **History carried with `git filter-repo` and merged.** Rejected: every commit is rewritten and its signature lost,
  each `#N` in a subject links this repository's issues, and the merge lands commits no pull request here reviewed.
- **NCode.Jose's `NCode.Jose.Secrets.*` packages referenced instead.** Rejected: NCodeGroup/Jose ADR-1592 moves the
  code here under its own names, and NCode.Jose takes NCode.Secrets' packages, not the other way.
- **Moved records renumbered.** Rejected: NCodeGroup/Jose ADR-1592 decision 7 keeps their numbers.
- **A copy at a tag (chosen).**

## Consequences

- `git blame` here starts at the copy, and the history before it stays public and tagged in NCodeGroup/Jose.
- Review compares the copy with the tag, so a reviewer reads only what decision 3 lists as changed.
- Smell: a copied file that differs from the tag beyond decision 3, or a bare `ADR-NNNN` that names a record of
  NCodeGroup/Jose.

## References

- [NCodeGroup/Jose ADR-1592][jose-1592] — the key model as the product NCode.Secrets
- [NCodeGroup/Jose ADR-1548][jose-1548] — how NCode.Jose's code arrived
- [ADR-1594](1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md):
  The product carries NCode.Jose's analyzer rules, banned-API lists and build guards as copies of its own
  — the product's analyzers, banned-API lists and build guards
- [#5](https://github.com/NCodeGroup/Secrets/issues/5) (this decision)

[jose-1548]: https://github.com/NCodeGroup/Jose/blob/v0.8.1/docs/decisions/1548-the-products-code-arrives-as-a-copy-of-ncodegroup-identity-at-a-release-tag-and-its-history-stays-there.md
[jose-1592]: https://github.com/NCodeGroup/Jose/blob/v0.8.1/docs/decisions/1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md
