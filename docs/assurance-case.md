# Assurance Case

This page states NCode.Secrets's security requirements, the threats it considers, and why
the design and the way it is built meet them. [architecture.md](architecture.md) describes the components;
[README.md](../README.md) is the user-facing summary.

## Security Requirements

NCode.Secrets is a library that holds a .NET application's cryptographic keys. It is expected to:

- **R1.** Keep the private material of a key it holds in memory encrypted, under a per-process AES-256-GCM key, and
  expose plaintext only in a pinned, zeroed buffer for the length of one operation
  ([ADR-1540](decisions/1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)).
- **R2.** Never release the private half of a key a key management service holds, and check every signature,
  plaintext and public key the service returns against the key's stored public half before using it
  ([ADR-1575](decisions/1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md)).
- **R3.** Refuse key material and configuration that is malformed or too weak: RSA keys under 2048 bits, symmetric
  keys under 128 bits, and key management service addresses that aren't HTTPS.
- **R4.** Draw every key and nonce it makes from the platform's cryptographically secure generator.
- **R5.** Call the platform's cryptography and the key management services' SDKs, and implement no primitive itself.
- **R6.** Ship packages whose origin a user can verify: nuget.org's signature and signed build provenance
  ([SECURITY.md](../SECURITY.md#verify-a-package)).

Users must not rely on it to:

- protect a key from code running in the same process, which can call the protection seam or read the per-process key;
- protect the copies of plaintext that the platform's key objects (`RSA`, `ECDsa`, `MLDsa` and others) make while an
  operation runs;
- authenticate its callers or decide who may use a key, or manage a key management service's own access policy.

## Threat Model

The trust boundary is the application's process. Everything inside it, the application's code and its dependencies,
is trusted; what crosses it, key files, configuration values, and the answers of a key management service, is not.

| Threat | In scope | Countered by |
| --- | --- | --- |
| A memory dump, crash report, swap or hibernation file reveals a private key | Yes | R1: keys stay encrypted in memory |
| Malformed or hostile key material, or a weak key, enters through import or configuration | Yes | R3: the key type descriptors and option validators check sizes and shapes |
| A key management service, or a tampered key reference, returns a wrong result | Yes | R2: every result is checked against the public half |
| A request to a key management service travels in clear text | Yes | R3: the Azure Key Vault options accept only HTTPS addresses, and the services' SDKs use HTTPS |
| Predictable keys or nonces | Yes | R4: `RandomNumberGenerator` |
| A weak or broken algorithm is chosen | Yes | R5 and the key type catalog, which offers no MD5, DES or RC4 |
| A compromised dependency or release | Yes | R6, pinned and reviewed dependencies, and signed provenance |
| Code in the same process reads a key | No | The process is trusted |
| Side channels in the platform's cryptography | No | The platform's cryptography owns them |
| Misconfigured access policy at a key management service | No | The service's operator owns it |

## Secure Design Principles Applied

- **Economy of mechanism.** The library calls .NET's cryptography and the services' SDKs and implements no primitive;
  protection is one small seam, `ISecretKeyMaterialProtector`, with one default.
- **Fail-safe defaults.** Private material is encrypted unless a caller replaces the protector; an invalid
  configuration fails option validation rather than falling back; an unrecognized key type or curve is refused.
- **Complete mediation.** Every key type reads its private material through the protector, and every remote result
  passes the local check before use.
- **Least privilege.** A remote key acts only as its row's kind, signing, decryption or key agreement; each key
  management service has its own opt-in package and the only reference to its SDK, enforced by the build guards
  ([architecture.md](architecture.md)); workflows run with read-only or empty tokens and grant write per job.
- **Open design.** The code, the decision records and this page are public, and the design rests on published
  algorithms.
- **Separation of privilege and psychological acceptability.** Keys live apart from code, in configuration or a
  key management service, and rotate by date without a rebuild.

## Common Weaknesses Countered

| CWE | Weakness | Countered by |
| --- | --- | --- |
| [CWE-316](https://cwe.mitre.org/data/definitions/316.html) | Cleartext storage of sensitive information in memory | R1 |
| [CWE-326](https://cwe.mitre.org/data/definitions/326.html) | Inadequate encryption strength | R3 |
| [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | Broken or risky cryptographic algorithm | R5 |
| [CWE-330](https://cwe.mitre.org/data/definitions/330.html) | Use of insufficiently random values | R4 |
| [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | Improper input validation | R3 |
| [CWE-319](https://cwe.mitre.org/data/definitions/319.html) | Cleartext transmission of sensitive information | R3 |
| [CWE-347](https://cwe.mitre.org/data/definitions/347.html) | Improper verification of cryptographic signature | R2 |
| [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | Use of hard-coded credentials | R2: private halves stay in the service; the history is scanned for secrets |

## Evidence

[//]: # "Maintainers: add the tests and the coverage the project keeps."

- **Gate:** `./build/dod.ps1` builds in Release with warnings as errors
  ([ADR-0100](decisions/project-template/0100-warnings-are-errors-in-every-project.md)), runs the analyzers and the
  banned-API list in `build/BannedSymbols.txt`
  ([ADR-0102](decisions/project-template/0102-disallowed-apis-are-banned-at-build-time.md)), and runs the tests; CI runs
  the commands on every pull request.
- **Static analysis:** with `.github/workflows/codeql.yml`, which runs CodeQL on every pull request, a fork's too, or
  else CodeQL's default setup configured and analyzing at least one language, the repository ruleset blocks a pull
  request that adds a CodeQL alert at warning level or above, or a security alert of any severity
  ([ADR-0005](decisions/project-template/0005-the-default-branch-accepts-changes-only-through-pull-requests.md),
  [ADR-0030](decisions/project-template/0030-the-code-scanning-rule-is-added-only-where-codeql-analyzes-a-language.md),
  [ADR-0044](decisions/project-template/0044-a-fork-pull-request-merges-without-a-bypass.md)).
- **Review:** every change reaches the default branch through a pull request with passing CI and every conversation
  resolved, and the ruleset refuses force pushes and deletion
  ([ADR-0005](decisions/project-template/0005-the-default-branch-accepts-changes-only-through-pull-requests.md),
  [ADR-0014](decisions/project-template/0014-every-pull-request-discussion-is-remediated-and-replied-to-before-it-merges.md)).
  NCode Review reviews each pull request and approves a clean one.
- **Dependencies:** pinned, and moved by reviewed updates
  ([ADR-0008](decisions/project-template/0008-external-inputs-are-pinned-and-kept-current.md)) that wait three days for
  a new version ([ADR-0009](decisions/project-template/0009-new-dependency-versions-wait-a-cooldown.md)). Dependabot
  proposes the updates. Central package management keeps one version of each package
  ([ADR-0101](decisions/project-template/0101-central-package-management.md)).
- **Release integrity:** packages are deterministic and source-linked
  ([ADR-0130](decisions/project-template/0130-source-link-and-symbol-packages.md)).
  `publish.yml` builds them from a tagged commit the default branch or a protected release line holds and pushes them
  through nuget.org trusted publishing with no stored key, from the `nuget` environment, which takes release tags only
  ([ADR-0074](decisions/project-template/0074-images-publish-from-protected-release-lines-and-only-where-releases-publish-and-their-check-caches-layers.md),
  [ADR-0135](decisions/project-template/0135-packages-are-published-from-a-github-release-through-trusted-publishing.md),
  [ADR-0137](decisions/project-template/0137-the-release-workflow-starts-package-publishing.md)), and each release
  carries signed provenance and an SBOM ([ADR-0139](decisions/project-template/0139-releases-carry-build-provenance.md),
  [ADR-0151](decisions/project-template/0151-release-follow-ups-are-jobs-publish-calls.md)).
  [SECURITY.md](../SECURITY.md#verify-a-package) says how to verify a package.
- **Response:** [SECURITY.md](../SECURITY.md) defines private reporting, coordinated disclosure and credit.

## Security Reviews

[//]: # "Maintainers: record each security review, newest first: its date, who did it, what it covered (the security
requirements and the trust boundary above) and what it found. The OpenSSF Best Practices gold level asks for one in
the last five years."

None recorded yet.
