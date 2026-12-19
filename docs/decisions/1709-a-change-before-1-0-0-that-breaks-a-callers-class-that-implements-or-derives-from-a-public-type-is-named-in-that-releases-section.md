# 1709. A change before 1.0.0 that breaks a caller's class that implements or derives from a public type is named in that release's section

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** NCode Group
- **Amends:** 1708

## Context

[ADR-1708](1708-a-public-member-a-release-before-1-0-0-removed-or-moved-is-named-in-that-releases-section-and-stays-as-1-0-0-shipped-it.md)
decision 1 names each public member that a release below 1.0.0 removed or moved in the section of `CHANGELOG.md`
for the release that made the change, so that a reader who upgrades from an early 0.x release finds every break
([#176](https://github.com/NCodeGroup/Secrets/issues/176)). A class of the caller's own that implements an
interface of the packages, or derives from one of their classes, also breaks when a release adds a member it must
implement or seals the class, though no member is removed. The packages' `PublicAPI` files and the type
declarations under `src/` at each tag from v0.1.0 to v1.0.0 show three such changes (read on 2026-12-19):

- **Members added to a public interface without a default body.** `ISecretKeyFactory` gains members in 0.3.0,
  0.4.0, 0.7.0, 0.12.0, 0.13.0 and 0.14.0, and `IRemoteKeyProvider` and `IRemoteSecretKey` each gain
  `DecapsulateAsync` in 0.12.0. No interface of the packages has a member with a default body at any of those
  tags. A caller implements `IRemoteKeyProvider` for a key management service of its own, as
  `docs/site/guides/write-a-remote-key-provider.mdx` shows.
- **A public class sealed.** 0.10.0 seals `SecretKeyExpiresWhenComparer`, which 0.9.1 holds with a public
  constructor.
- **An abstract member added to a public class.** 0.2.0 declares the abstract `HasPrivateKey` on
  `AsymmetricSecretKey`, a move that 0.2.0's section names under ADR-1708. No other tag adds an abstract member
  to a class that an earlier tag holds.

No tag from v0.1.0 to v1.0.0 makes a public class abstract or static, adds a base to a public interface, or
removes a default body from an interface member.

## Decision

**A change that a release below 1.0.0 made to a public type, which breaks a class of the caller's own that
implements or derives from it, is named in that release's section of `CHANGELOG.md` as ADR-1708 names a removed
or moved member, and the API stays as 1.0.0 shipped it.**

This record amends ADR-1708, whose decision 1 covers removed and moved members alone: the same kind of entry
names these changes too.

1. **What gets an entry.** A member that a release adds to a public interface without a default body, an
   abstract member that it adds to a public class a caller can derive from, and a public class that it seals.
2. **Where it goes.** Under `### Changed`, in the section of the first release whose tag holds the change,
   starting with `**Breaking:**`, and never in an entry file of `changelog.d/`, as ADR-1708 decision 1 says. One
   entry names every member that one release adds to its interfaces, and says what a class of the caller's own
   does: implements those members, or, for a sealed class, uses the class instead of deriving from it.
3. **The API stays as 1.0.0 shipped it.** The interfaces keep their members without default bodies, and
   `SecretKeyExpiresWhenComparer` stays sealed
   ([ADR-1608](1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md)).

## Options considered

- **Name removed and moved members alone, as ADR-1708 does.** Rejected: a reader whose class implements
  `IRemoteKeyProvider` and who upgrades from 0.11.1 finds no entry for the member the compiler asks for.
- **One entry for every such break, in the section of 1.0.0.** Rejected: a reader who upgrades between two 0.x
  releases reads the sections between them, and 1.0.0's isn't one of them.
- **Default bodies for the added members.** Rejected: ADR-1608 promises the API as 1.0.0 shipped it, and a
  default body that throws turns a compile error into a failure at run time.
- **Each change named in the section of the release that made it (chosen).**

## Consequences

- A reader whose class implements `ISecretKeyFactory`, `IRemoteKeyProvider` or `IRemoteSecretKey`, or derives
  from `SecretKeyExpiresWhenComparer`, finds each member to add, and the release that asks for it, in the
  sections between the two versions.
- The sections of 0.3.0, 0.4.0, 0.7.0, 0.10.0, 0.12.0, 0.13.0 and 0.14.0 each hold a `### Changed` group: after the
  `### Added` group in 0.3.0, 0.4.0, 0.12.0, 0.13.0 and 0.14.0, before the `### Removed` group in 0.10.0, and alone
  in 0.7.0, whose section held no entry.
- Smell: a member that a tag below 1.0.0 adds to a public interface without a default body, an abstract member
  that it adds to a public class, or a public class that it seals, which no section names.

## References

- `CHANGELOG.md`, the sections of 0.2.0 to 0.14.0
- `src/NCode.Secrets.Abstractions/KeyMaterial/ISecretKeyFactory.cs`,
  `src/NCode.Secrets.Abstractions/RemoteKeys/IRemoteKeyProvider.cs`,
  `src/NCode.Secrets.Abstractions/Keys/IRemoteSecretKey.cs` and
  `src/NCode.Secrets.Abstractions/Collections/SecretKeyExpiresWhenComparer.cs`
- [ADR-1708](1708-a-public-member-a-release-before-1-0-0-removed-or-moved-is-named-in-that-releases-section-and-stays-as-1-0-0-shipped-it.md):
  the record this one amends.
- [ADR-1608](1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md):
  the public API is stable from 1.0.0.
- [#176](https://github.com/NCodeGroup/Secrets/issues/176)
