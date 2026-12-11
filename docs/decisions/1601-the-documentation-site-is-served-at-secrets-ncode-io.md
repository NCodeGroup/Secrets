# 1601. The documentation site is served at secrets.ncode.io

- **Status:** Accepted
- **Date:** 2026-12-11
- **Deciders:** NCode Group

## Context

NCode.Secrets explains its packages in `README.md`, each package's readme and its decision records, and one page per
package can't hold the concepts and a guide for each task. NCode Group serves each library's documentation under
`ncode.io`, one subdomain per library, built with the NCodeGroup/docs toolchain on Astro Starlight
([project-template ADR-0095](project-template/0095-a-web-frontend-uses-typescript-react-and-mui-and-a-documentation-site-uses-starlight.md)).
The zone's records are DNS only, and the NCodeGroup organization has verified `ncode.io` for GitHub Pages, so no
other account can serve a site under it (NCodeGroup/docs `README.md`, One-time setup, at v0.26.0). The toolchain's
deploying run reads the site's URL from the repository's Pages settings; a pull request's build, and the packages'
project website, read `site.url` in `docs/site/site.config.json`
([project-template ADR-0152](project-template/0152-a-packages-project-page-is-its-documentation-site.md)).

## Decision

**The documentation site is served at https://secrets.ncode.io/, from the root path, and built from `docs/site/` by
the NCodeGroup/docs toolchain that `.github/workflows/docs.yml` pins by commit.**

1. `secrets.ncode.io` is a CNAME record to `ncodegroup.github.io`, DNS only, so GitHub Pages serves the site and
   issues its certificate.
2. The repository's Pages source is GitHub Actions, its custom domain `secrets.ncode.io` with HTTPS enforced, and the
   `github-pages` environment deploys from `main` only.
3. `site.url` is `https://secrets.ncode.io`, and no project file sets `PackageProjectUrl`.
4. The `docs_url` answer is `https://secrets.ncode.io/`, so every readme header carries the documentation badge; the
   readmes keep an overview and link the site for the rest.
5. Every C# sample on the site is a test's region, between `// begin-snippet: <Key>` and `// end-snippet`, that the
   site's build includes by its key, so each sample compiles and runs with the tests.

## Options considered

- **The readmes alone.** Rejected: they can't hold the concepts and a guide for each task.
- **`https://ncodegroup.github.io/Secrets/`.** Rejected: NCode Group's documentation lives under its own domain.
- **A subdomain of `ncode.io` named for the library (chosen)**, as
  [NCodeGroup/Buffers ADR-1026](https://github.com/NCodeGroup/Buffers/blob/main/docs/decisions/1026-the-documentation-site-is-served-at-buffers-ncode-io.md)
  chose `buffers.ncode.io`.

## Consequences

- Once the custom domain is set, GitHub Pages redirects `https://ncodegroup.github.io/Secrets/` to the site.
- nuget.org shows the site as each package's project website from the next published release.
- A pull request that removes a test region a page includes fails the site's build.

## References

- `.github/workflows/docs.yml`, `build/site.mjs`, `docs/site/site.config.json`
- [#20](https://github.com/NCodeGroup/Secrets/issues/20) (this decision)
