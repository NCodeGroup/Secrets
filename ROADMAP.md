# Roadmap

What NCode.Secrets intends to do over the next year. Open issues hold the detail and the current state; this page
is the direction. It is reviewed at least once a year and when a release changes it.

## Scope

NCode.Secrets covers what [README.md](README.md) describes. A feature outside that starts as an issue, where the
maintainers say whether it fits.

## Next Twelve Months

- **Key management services.** Hold more of the post-quantum algorithms in the three supported services as each
  service makes them generally available, such as ML-KEM in Google Cloud KMS
  ([#57](https://github.com/NCodeGroup/Secrets/issues/57)).
- **A stable API.** Grow each package's public API by additions within 1.x, as
  [docs/api-compatibility.md](docs/api-compatibility.md) says, and drop the `SYSLIB5006` suppressions once .NET
  makes its SLH-DSA and composite ML-DSA types stable
  ([ADR-1608](docs/decisions/1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md)).
- **Supply chain.** Keep external inputs pinned and current
  ([ADR-0008](docs/decisions/project-template/0008-external-inputs-are-pinned-and-kept-current.md)),
  and raise the OpenSSF Scorecard score where the repository controls it
  ([ADR-0020](docs/decisions/project-template/0020-github-projects-are-scored-by-openssf-scorecard.md)).
- **OpenSSF Best Practices.** Reach the silver level, which needs a second owner for continuity
  ([GOVERNANCE.md](GOVERNANCE.md#continuity), [docs/best-practices-badge.md](docs/best-practices-badge.md)).

## Not Planned

- Implementing a cryptographic primitive: the library calls the platform's cryptography and the services' SDKs.
- Deciding who may use a key: authorization stays with the application and the key management service.
