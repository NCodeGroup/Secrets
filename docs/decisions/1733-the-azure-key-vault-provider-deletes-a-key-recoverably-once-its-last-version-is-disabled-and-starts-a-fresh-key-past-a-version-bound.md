# 1733. The Azure Key Vault provider deletes a key recoverably once its last version is disabled, and starts a fresh key past a version bound

- **Status:** Accepted
- **Date:** 2026-12-28
- **Deciders:** NCode Group
- **Amends:** 1576, 1577

## Context

ADR-1576 decision 3 makes each key the Azure Key Vault provider creates a new version of the one Key Vault key named
after its group, and decision 5 lists the permissions of its calls, none of which deletes a key. ADR-1577 decision 4
makes `DestroyKeyAsync` disable the key version and never delete or purge the key, because Key Vault deletes whole keys
only.

A group's key gains a version at every rotation and loses none, so the versions Key Vault keeps grow without bound.
Deleting a key deletes all its versions. In a vault with soft delete, which every new vault has, a deleted key is kept
for the vault's retention period, 7 to 90 days and 90 by default, can be recovered until then, and holds its name until
it is purged; in a vault without it, a deleted key is gone. Each key version reports its `recoveryLevel`, such as
`Recoverable+Purgeable`, `CustomizedRecoverable` or `Purgeable`.

## Decision

**The Azure Key Vault provider deletes a key, recoverably, once destroying a version leaves it no enabled version, and
creates a group's next key under a fresh name once the group's key holds `MaxKeyVersions` versions.**

1. **Destruction.** `DestroyKeyAsync` disables the key version, as before. It then lists the key's versions and, when
   the key has at least one, none of them enabled, and each one's recovery level contains `Recoverable`, starts the
   key's deletion with `StartDeleteKeyAsync` and doesn't wait for it. A version whose state is unknown counts as
   enabled. A listing refused with 403 or 404, or a deletion refused with 403, 404 or 409, completes, so an identity
   without `list` or `delete` destroys a key as before, and a key in a vault without soft delete is never deleted. This
   amends ADR-1577 decision 4.
2. **Creation.** `AzureKeyVaultRemoteKeyProviderOptions.MaxKeyVersions`, from 1 to 1000 and 25 by default, bounds the
   versions of one key. `CreateKeyAsync` tries the group's names in turn: the name of ADR-1576 decision 3 first, then
   that name with `-2`, `-3` and so on, such as `group-1-h-2`. It counts each name's versions, stopping at the bound, and
   creates the key under the first name that holds fewer; a listing refused with 403 or 404 counts none, and a creation
   refused with 409, because a deleted key the vault still keeps holds the name, goes on to the next name. After 100
   names it throws `InvalidOperationException`. Each key carries the group tag as before, so the listing of ADR-1577
   finds every name's keys. This amends ADR-1576 decision 3.
3. **Permissions.** Creating a key also needs `list`, and destroying one `list` and `delete`; without them the provider
   works as before. No call purges a key. This amends ADR-1576 decision 5.
4. **Failures.** `DestroyKeyAsync` throws a listing or deletion failure other than 403, 404 or 409 after its disable
   succeeded. A group key already past the default bound of 25 versions moves to a fresh name on the next creation,
   which a host delays by raising `MaxKeyVersions`.

## Options considered

- **Leaving the disabled versions in place.** Rejected: they grow without bound.
- **Deleting the key even without soft delete, or purging it.** Rejected: the destruction couldn't be undone, against
  ADR-1577 decision 4.
- **A new key name for every key.** Rejected: the vault's key list would grow by one name per rotation.
- **Delete when the last version is disabled, and a fresh name past a bound (chosen).**

## Consequences

- A key holds at most `MaxKeyVersions` versions, and a key whose versions are all disabled is deleted and kept, with
  every version disabled, for the vault's retention period, during which an operator can recover it.
- A creation that races a destruction can add a version to a key that the destruction then deletes, since the listing
  and the deletion are two calls; the key is recoverable, and its owner's next rotation creates another.
- A deleted key holds its name until the vault purges it, so the group's next key takes the next name.
- A group name within 4 characters of Key Vault's 127-character limit for a key name leaves no room for a later name's
  suffix, so a creation that needs that name fails.
- Smell: a provider that purges a Key Vault key, deletes a key that has an enabled version or a version whose recovery
  level isn't recoverable, or creates a version under a name that holds `MaxKeyVersions` versions.

## References

- ADR-1576 and ADR-1577, which this record amends
- Azure Key Vault, read 2026-12-28:
  [soft-delete overview](https://learn.microsoft.com/azure/key-vault/general/soft-delete-overview) and
  [Get Key Versions](https://learn.microsoft.com/rest/api/keyvault/keys/get-key-versions/get-key-versions)
