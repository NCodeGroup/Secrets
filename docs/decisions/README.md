# Architecture Decision Records

How NCode.Secrets records its decisions: one short Markdown file per decision, kept in this folder and changed in
the same pull request as the code it explains.

## When to Write One

Write a record for a non-obvious choice that someone would otherwise question again: a design with real alternatives,
a trade-off that looks wrong without its reasons, or a departure from the project template. The conventions themselves
go in `AGENTS.md` or the instruction files it lists; a record explains why a convention is what it is.
`/analyze-decision` compares the options and writes one, in a worktree of its own, where it lands with the plan that
builds it. Work bigger than one plan starts as a design document in `docs/designs/`, from
[its template](../designs/_template.md), and each of its decisions becomes a record here when its phase lands.

## How to Write One

- Copy [0000-template.md](0000-template.md) to `NNNN-kebab-case-title.md`, starting from `1000`. Numbers below 1000
  are the project template's, in [project-template/](project-template/README.md), so an ADR number names one record
  across both folders. `.template/Test-AdrIndex.ps1` fails a new record numbered below 1000; records the project
  already had keep their numbers.
- Take a number no one else holds. Fetch first, then take the next number above the highest record numbered 1000 or more
  on `origin/<default branch>` here and in NCodeGroup/Jose, which `gh api repos/NCodeGroup/Jose/contents/docs/decisions`
  lists, and above any record an open branch, pull request or worktree of either repository is writing, so that no
  number names two records across the two. In a session that reaches only the repositories attached to it, such as a
  Claude Code cloud session, attach NCodeGroup/Jose for reading first, or take the same listing from a read-only shallow
  clone of it. Check again after rebasing or merging the default branch, and when the number was taken meanwhile,
  renumber the file, its title, its index row and every link to it. Two records never share a number;
  `.template/Test-AdrIndex.ps1` fails when two records here do.
- ADR-1654 and ADR-1655 are the one exception: each names a record here and another in NCodeGroup/Jose. Each
  repository keeps its own, so a bare `ADR-1654` or `ADR-1655` here, and every link here to either, names this
  repository's record, and a mention of Jose's cites it as `NCodeGroup/Jose ADR-1654` or `NCodeGroup/Jose ADR-1655`,
  as `AGENTS.md` asks of every record of NCodeGroup/Jose. Neither is renumbered: an accepted record's text changes
  only in its status line, and a new number would break every link to its file.
- Add the record to the index below, in the same change.

## Statuses

- `Proposed`: the decision is open.
- `Accepted`: the decision holds.
- `Deprecated`: the decision no longer applies, and nothing replaces it.
- `Superseded by NNNN`: a later record replaces it whole.

Never rewrite the decision of an accepted record; fixing a typo or a broken link is fine. A changed decision is a new
record, and the old record's status and index row say so. When the new record changes only part of the old one, the old
one stays `Accepted` with a note, "Accepted (amended by NNNN)", and the new one's index row says "(amends NNNN)". A
record amended again keeps each number in its note, in ascending order, such as "Accepted (amended by 0012 and 0015)",
and an index row whose record both amends one and is amended holds both notes, the amends first. A record that amends
several lists their numbers in ascending order too: in its `Amends:` line, in its index row's "(amends NNNN)" note and
in the same note on `docs/site/reference/decisions.mdx`, such as "(amends 1596, 1600)". A record that one record
replaces while another changes the rules it held, in the same change, names both on its status line and index row,
"Superseded by NNNN and MMMM", and drops its "(amended by NNNN)" note: an earlier amendment stays recorded in the
amending record's `Amends:` line and its index row. A record that supersedes one record and amends another has a
`Supersedes:` line and an `Amends:` line, and its index row and its line on `docs/site/reference/decisions.mdx` give one
note that names both, the supersedes first and a semicolon between them, such as "(supersedes 1657; amends 1668)". The
superseded record's line on that page stays as it was, with its title and any note of its own, since the page gives no
status. The old record's text is not edited beyond its status line.

## What a Record Is

A record is a decision the project made, not an authority. Where an external standard or current security practice
governs, it wins: a record that conflicts with one is superseded to align with it, never cited to justify the
deviation.

## Writing Rules

- Write every section in the present tense, so it reads the same a year later: what is, and why. Avoid words that
  date it, such as "now", "new", "currently", "previously", "originally", "we decided to change" or "the first
  version"; the history belongs in the commit log and in the records a record supersedes.
- Give a volatile fact (a price, a quota, a limit, a supported version) its source and the date it was read, and mark
  an estimate as an estimate.
- Name a pinned tool, package, action or template version by the file that pins it, such as a workflow or
  `.copier-answers.yml`, never by its version number, so a routine pin bump leaves the record true.
- Keep a record short, and link to the code, issues and records it depends on rather than restating them.
- Name a .NET release by its role, such as the release the target framework names or the SDK `global.json` pins,
  never by its number, except in a link to a source file at a release tag.
- Write an issue or a pull request as a full link at every mention, such as
  `[#48](https://github.com/NCodeGroup/Secrets/issues/48)`, never as a bare `#<number>`, which links nowhere where
  the record is read outside GitHub.
- Leave out test counts, such as how many tests a change adds or a run passes: the next change to the tests makes
  them wrong.

## The Template's Decisions

The project template's own decisions are in [project-template/](project-template/README.md). Template updates replace
that folder. To decide otherwise, write a record here that says "Supersedes: project-template ADR-NNNN" and list the
override in `AGENTS.md`.

## Index

One row per record of NCode.Secrets's own, numbered from 1000; an empty table means it has none. The template's
records are indexed in [project-template/](project-template/README.md).

| ADR | Decision | Status |
| --- | --- | --- |
| [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md) | A secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam | Accepted (amended by 1701) |
| [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md) | A key type is one registered descriptor in one catalog, and stored key material is decoded by its encoding | Accepted (amended by NCodeGroup/Jose ADR-1592) |
| [ADR-1561](1561-a-key-is-generated-on-one-named-curve-and-only-a-symmetric-key-is-checked-by-its-type-and-size.md) | A key is generated on one named curve, and only a symmetric key is checked by its type and size | Accepted (amended by NCodeGroup/Jose ADR-1592) |
| [ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md) | A remote key provider is described by data and reads, signs and decrypts by key identifier | Accepted (amended by 1574, 1604, 1710, 1744, 1745, 1749) |
| [ADR-1569](1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md) | Each key management service has a remote-key provider package whose client is its public seam | Accepted (amended by NCodeGroup/Jose ADR-1592 and ADR-1746) |
| [ADR-1572](1572-a-generated-symmetric-key-is-revealed-once-as-base64url-text-in-a-secret-that-its-caller-disposes.md) | A generated symmetric key is revealed once as base64url text in a Secret that its caller disposes (amends NCodeGroup/Jose ADR-1567) | Accepted (amended by NCodeGroup/Jose ADR-1573) |
| [ADR-1574](1574-a-remote-key-provider-names-the-keys-it-creates-under-a-prefix-the-host-configures.md) | A remote key provider names the keys it creates under a prefix the host configures (amends 1568) | Accepted |
| [ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md) | A remote key is an RSA or ECC key that holds its public half, acts only as its row's kind, and has every result checked locally | Accepted (amended by 1604) |
| [ADR-1576](1576-each-remote-key-provider-creates-its-rows-keys-with-the-matching-usage-and-needs-only-the-permissions-of-its-calls.md) | Each remote key provider creates its rows' keys with the matching usage and needs only the permissions of its calls | Accepted (amended by 1604, 1655, 1733, 1745) |
| [ADR-1577](1577-a-remote-key-provider-lists-only-its-configured-locations-keys-retags-a-key-by-its-identifier-and-destroys-keys-recoverably.md) | A remote key provider lists only its configured location's keys, retags a key by its identifier, and destroys keys recoverably | Accepted (amended by 1733, 1744) |
| [ADR-1578](1578-one-resolver-reads-every-remote-key-one-prover-proves-it-and-one-exception-refuses-it.md) | One resolver reads every remote key, one prover proves it, and one exception refuses it | Accepted (amended by 1604, 1744) |
| [ADR-1579](1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md) | A key signs and encrypts only in its active window, and verifies and decrypts only in its validity window | Accepted (amended by NCodeGroup/Jose ADR-1587 and ADR-1722) |
| [ADR-1581](1581-a-certificate-key-carries-its-issuers-certificates-and-one-factory-method-builds-it-from-a-whole-chain.md) | A certificate key carries its issuers' certificates, and one factory method builds it from a whole chain | Accepted |
| [ADR-1582](1582-a-generated-key-returns-its-public-half-beside-it-and-only-material-without-a-secret-is-stored-unencrypted.md) | A generated key returns its public half beside it, and only material without a secret is stored unencrypted | Accepted |
| [ADR-1590](1590-an-akp-key-is-created-through-the-key-factory-as-an-rsa-or-elliptic-curve-key-is.md) | An AKP key is created through the key factory as an RSA or elliptic-curve key is (amends NCodeGroup/Jose ADR-1118) | Accepted (amended by 1604, 1606, 1620) |
| [ADR-1593](1593-the-key-models-code-arrives-as-a-copy-of-ncodegroup-jose-at-a-release-tag-and-its-history-stays-there.md) | The key model's code arrives as a copy of NCodeGroup/Jose at a release tag, and its history stays there | Accepted |
| [ADR-1594](1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md) | The product carries NCode.Jose's analyzer rules, banned-API lists and build guards as copies of its own | Accepted (amended by 1606, 1657) |
| [ADR-1595](1595-every-asymmetric-key-says-whether-it-holds-its-private-half-and-a-collections-current-key-is-the-active-match-that-activated-last.md) | Every asymmetric key says whether it holds its private half, and a collection's current key is the active match that activated last | Accepted (amended by 1721) |
| [ADR-1596](1596-a-protected-key-is-imported-through-the-key-factory-and-its-family-is-read-from-its-pem-label-or-pkcs8-algorithm.md) | A protected key is imported through the key factory, and its family is read from its PEM label or PKCS#8 algorithm | Accepted (amended by 1600, 1602, 1609) |
| [ADR-1597](1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md) | ML-KEM and SLH-DSA keys are key types of their own, created through the key factory as an AKP key is | Accepted (amended by 1600, 1604, 1605, 1606) |
| [ADR-1598](1598-keys-listed-in-configuration-load-as-the-host-starts-and-reload-on-change-and-an-entry-the-model-refuses-fails-the-load.md) | Keys listed in configuration load as the host starts and reload on change, and an entry the model refuses fails the load | Accepted |
| [ADR-1599](1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md) | Remote key calls are traced and measured through one static activity source and meter, and no secret reaches telemetry (supersedes project-template ADR-0113 in part) | Accepted (amended by 1604, 1656, 1669, 1744, 1745) |
| [ADR-1600](1600-ml-kem-and-slh-dsa-keys-import-encrypted-and-by-their-family-as-the-other-asymmetric-keys-do.md) | ML-KEM and SLH-DSA keys import encrypted and by their family as the other asymmetric keys do (amends 1596, 1597) | Accepted (amended by 1602, 1605) |
| [ADR-1601](1601-the-documentation-site-is-served-at-secrets-ncode-io.md) | The documentation site is served at secrets.ncode.io | Accepted |
| [ADR-1602](1602-an-elliptic-curve-private-key-is-imported-as-an-ecdsa-key-whatever-key-usage-its-pkcs8-names.md) | An elliptic-curve private key is imported as an ECDsa key, whatever key usage its PKCS#8 names (amends 1596, 1600) | Accepted |
| [ADR-1603](1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md) | The key model's helpers live in NCode.Secrets, and every await in its packages takes ConfigureAwait(false) (supersedes project-template ADR-0133 in part) | Accepted (amended by 1712, 1713, 1719 and 1721) |
| [ADR-1604](1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md) | A remote key is also an ML-DSA, SLH-DSA or ML-KEM key, and an ML-KEM key decapsulates through an operation of its own (amends 1568, 1575, 1576, 1578, 1590, 1597, 1599) | Accepted (amended by 1655, 1744) |
| [ADR-1605](1605-composite-ml-dsa-keys-are-a-key-type-of-their-own-created-through-the-key-factory-and-refused-where-the-platform-lacks-their-combination.md) | Composite ML-DSA keys are a key type of their own, created through the key factory and refused where the platform lacks their combination (amends 1597, 1600) | Accepted |
| [ADR-1606](1606-a-test-is-skipped-where-the-platform-lacks-what-it-needs-and-ci-requires-each-post-quantum-algorithm-its-runner-has.md) | A test is skipped where the platform lacks what it needs, and CI requires each post-quantum algorithm its runner has (amends 1590, 1594, 1597) | Accepted (amended by 1607) |
| [ADR-1607](1607-ci-requires-composite-ml-dsa-wherever-its-runner-has-ml-dsa.md) | CI requires composite ML-DSA wherever its runner has ML-DSA (amends 1606) | Accepted |
| [ADR-1608](1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md) | The public API is stable from 1.0.0, its members that name an experimental .NET type included | Accepted |
| [ADR-1609](1609-an-elliptic-curve-import-refuses-a-curve-the-platform-lacks-or-a-point-off-its-curve-with-a-cryptographicexception.md) | An elliptic-curve import refuses a curve the platform lacks, or a point off its curve, with a CryptographicException (amends 1596) | Accepted |
| [ADR-1620](1620-an-akp-key-is-created-from-an-ml-dsa-certificate-as-an-rsa-or-elliptic-curve-key-is-with-its-issuers-certificates.md) | An AKP key is created from an ML-DSA certificate as an RSA or elliptic-curve key is, with its issuers' certificates (amends 1590) | Accepted |
| [ADR-1654](1654-every-package-but-the-google-cloud-kms-provider-is-trim-and-aot-compatible-and-configuration-binds-through-the-source-generator.md) | Every package but the Google Cloud KMS provider is trim and AOT compatible, and configuration binds through the source generator | Accepted |
| [ADR-1655](1655-google-cloud-kms-holds-ml-kem-keys-as-software-keys-that-decapsulate-through-the-service.md) | Google Cloud KMS holds ML-KEM keys as software keys that decapsulate through the service (amends 1576, 1604) | Accepted |
| [ADR-1656](1656-the-provider-catalogs-providers-record-key-creation-destruction-and-retagging-tagged-without-a-key-identifier.md) | The provider catalog's providers record key creation, destruction and retagging, tagged without a key identifier (amends 1599) | Accepted (amended by 1669, 1744) |
| [ADR-1657](1657-a-project-outside-src-sets-ispackable-to-false-in-its-own-project-file-the-file-the-templates-scripts-read.md) | A project outside src/ sets IsPackable to false in its own project file, the file the template's scripts read (amends 1594) | Superseded by 1707 |
| [ADR-1667](1667-key-material-imports-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md) | Key material imports are fuzzed with SharpFuzz and libFuzzer, and only a documented failure refuses an input | Accepted (amended by 1724) |
| [ADR-1668](1668-key-material-access-protection-and-lookup-are-benchmarked-in-a-project-nothing-runs-against-a-committed-baseline.md) | Key material access, protection and lookup are benchmarked in a project nothing runs, against a committed baseline | Accepted (amended by 1706, 1707) |
| [ADR-1669](1669-the-provider-catalogs-providers-record-each-key-listing-as-one-call-without-an-algorithm.md) | The provider catalog's providers record each key listing as one call, without an algorithm (amends 1599, 1656) | Accepted |
| [ADR-1701](1701-a-key-holds-no-platform-object-between-operations-and-the-caller-that-exports-one-owns-and-disposes-it.md) | A key holds no platform object between operations, and the caller that exports one owns and disposes it (amends 1540) | Accepted (amended by 1702) |
| [ADR-1702](1702-a-public-key-verifies-with-net-objects-it-keeps-in-a-pool-each-used-by-one-caller-at-a-time-and-released-with-the-key.md) | A public key verifies with .NET objects it keeps in a pool, each used by one caller at a time and released with the key (amends 1701) | Accepted (amended by 1706) |
| [ADR-1706](1706-a-public-rsa-key-encrypts-with-the-net-objects-its-pool-keeps-as-it-verifies-with-them.md) | A public RSA key encrypts with the .NET objects its pool keeps, as it verifies with them (amends 1668, 1702) | Accepted |
| [ADR-1707](1707-a-project-outside-src-takes-ispackable-from-its-folder-alone-since-the-templates-scripts-read-it-through-msbuild.md) | A project outside src/ takes IsPackable from its folder alone, since the template's scripts read it through MSBuild (supersedes 1657; amends 1668) | Accepted |
| [ADR-1708](1708-a-public-member-a-release-before-1-0-0-removed-or-moved-is-named-in-that-releases-section-and-stays-as-1-0-0-shipped-it.md) | A public member a release before 1.0.0 removed or moved is named in that release's section, and stays as 1.0.0 shipped it | Accepted (amended by 1709) |
| [ADR-1709](1709-a-change-before-1-0-0-that-breaks-a-callers-class-that-implements-or-derives-from-a-public-type-is-named-in-that-releases-section.md) | A change before 1.0.0 that breaks a caller's class that implements or derives from a public type is named in that release's section (amends 1708) | Accepted |
| [ADR-1710](1710-an-os-key-store-provider-reaches-tpm-and-hsm-keys-through-cng-and-openssl-providers-and-creates-lists-and-destroys-none.md) | An OS key store provider reaches TPM and HSM keys through CNG and OpenSSL providers, and creates, lists and destroys none (amends 1568) | Accepted (amended by 1746) |
| [ADR-1711](1711-a-keys-certificate-is-bound-to-its-private-half-as-an-ephemeral-key-in-memory-and-a-caller-on-windows-chooses-the-key-store-schannel-needs.md) | A key's certificate is bound to its private half as an ephemeral key in memory, and a caller on Windows chooses the key store SChannel needs | Accepted |
| [ADR-1712](1712-the-key-models-public-key-format-reader-lives-with-its-contracts-its-parameter-set-catalogs-are-public-and-a-public-key-der-may-be-returned-as-an-array.md) | The key model's public-key format reader lives with its contracts, its parameter-set catalogs are public, and a public key's DER may be returned as an array (supersedes project-template ADR-0112 in part; amends 1603) | Accepted (amended by 1713) |
| [ADR-1713](1713-a-symmetric-keys-lease-and-the-parameter-set-catalogs-live-in-the-contracts-package-and-ncode-secrets-forwards-them.md) | A symmetric key's lease and the parameter-set catalogs live in the contracts package, and NCode.Secrets forwards them (amends 1603, 1712) | Accepted (amended by 1719, 1747) |
| [ADR-1719](1719-the-key-material-protectors-helpers-live-with-the-protector-and-the-algorithm-size-checks-are-obsolete.md) | The key material protector's helpers live with the protector, and the algorithm-size checks are obsolete (amends 1603, 1713) | Accepted (amended by 1747) |
| [ADR-1721](1721-the-key-selection-rules-live-with-their-criteria-in-the-contracts-package-and-ncode-secrets-forwards-them.md) | The key selection rules live with their criteria in the contracts package, and NCode.Secrets forwards them (amends 1595, 1603) | Accepted (amended by 1747) |
| [ADR-1724](1724-the-public-key-pem-reader-remote-key-references-and-service-results-are-fuzzed-and-a-target-checks-what-it-accepts.md) | The public key PEM reader, remote key references and service results are fuzzed, and a target checks what it accepts (amends 1667) | Accepted |
| [ADR-1733](1733-the-azure-key-vault-provider-deletes-a-key-recoverably-once-its-last-version-is-disabled-and-starts-a-fresh-key-past-a-version-bound.md) | The Azure Key Vault provider deletes a key recoverably once its last version is disabled, and starts a fresh key past a version bound (amends 1576, 1577) | Accepted |
| [ADR-1744](1744-one-contract-per-remote-key-operation-found-by-the-services-name-and-every-call-may-name-an-access.md) | One contract per remote-key operation, found by the service's name, and every call may name an access (amends 1568, 1577, 1578, 1599, 1604, 1656) | Accepted (amended by 1748 and 1750) |
| [ADR-1745](1745-a-key-is-wrapped-under-a-services-key-through-a-contract-of-its-own-that-says-whether-it-binds-a-context.md) | A key is wrapped under a service's key through a contract of its own that says whether it binds a context (amends 1568, 1576, 1599) | Accepted (amended by 1750) |
| [ADR-1746](1746-the-provider-packages-vendor-types-are-internal-and-each-service-has-one-configuration-section-for-every-role.md) | The provider packages' vendor types are internal, and each service has one configuration section for every role (amends 1569, 1710) | Accepted (amended by 1750) |
| [ADR-1747](1747-ncode-secrets-2-0-drops-the-forwarded-and-obsolete-types-and-lands-one-story-at-a-time-on-main.md) | NCode.Secrets 2.0 drops the forwarded and obsolete types, and lands one story at a time on main (amends 1713, 1719, 1721) | Accepted |
| [ADR-1748](1748-only-a-key-manager-has-a-recording-decorator-and-the-key-model-records-each-call-that-uses-a-key.md) | Only a key manager has a recording decorator, and the key model records each call that uses a key (amends 1744) | Accepted (amended by 1750) |
| [ADR-1749](1749-google-cloud-kms-sends-a-refused-ciphertext-a-second-time-before-it-reads-the-refusal-as-the-keys.md) | Google Cloud KMS sends a refused ciphertext a second time before it reads the refusal as the key's (amends 1568) | Accepted |
| [ADR-1750](1750-a-remote-key-capability-is-found-by-its-contract-type-from-registered-contracts.md) | A remote-key capability is found by its contract type, from registered contracts (amends 1744, 1745, 1746, 1748) | Accepted |
