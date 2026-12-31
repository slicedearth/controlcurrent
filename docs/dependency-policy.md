# Dependency policy

## Locked application dependencies

The application lockfile fixes the build, browser-data, validation and test
dependencies. The deployed site is static: it has no accounts, telemetry,
server runtime or runtime source requests.

Dependencies must have a compatible licence, support the documented runtime,
and pass the unit, type, build, browser, accessibility and publication audits.
CI verifies registry signatures and audits the complete application graph,
including development dependencies. Signature verification establishes registry
provenance, not that a package is benign.

The exact esbuild install script in `package.json` is permitted for the build.
Optional fsevents scripts are denied. New lifecycle scripts or changes to these
permissions require review.

## Standard package-manager distribution

`.nvmrc` pins the hosted Node release. `packageManager` and `engines.npm` pin npm;
the workflows install that exact upstream distribution and check its version
before `npm ci`. The installation is confined to the runner. Local development
should select the same versions without replacing unrelated system tools.

The project does not maintain a reconstructed npm runtime or a second lockfile.
An application `npm audit` does not audit npm's own bundled dependencies. The
upstream npm distribution, including any reported issues in its bundled graph,
is part of the trusted build-tool boundary. Removing the former reconstruction
is not a claim that those packages were individually repaired. Review Node and
npm release notes when updating their pins; do not describe a clean application
audit as a clean package-manager audit.

Package-manager caching remains disabled. Checkouts do not retain repository
credentials. The final deployment job installs no project dependencies and
rechecks the exact verified main commit after environment approval.

## Routine dependency updates

Dependabot groups weekly production and development minor/patch updates. Actions
updates are grouped separately and remain pinned to full commit SHAs. Major
updates are proposed separately for review. Browser-source packages use the
source-refresh workflow so the selected data and history travel with their
package updates.

The dependency auto-merge workflow is disabled unless `DEPENDENCY_AUTOMERGE` is
`true` and the maintenance app is configured. It follows completed dependency
checks and also checks the queue daily. A manual dispatch defaults to a read-only
dry run.

An eligible update must:

- be a same-repository, single, verified Dependabot commit on current main;
- change only the application manifest/lock or immutable action pins;
- contain compatible stable version updates, with no new declarations, licence
  changes, install scripts, source-data changes or signature trust-package changes;
- have successful latest attempts of CI (`verify` and `browser`), CodeQL
  (`analyse`) and dependency review (`review`) for its exact head;
- have complete metadata, no failed or pending additional checks, no outstanding
  request for changes, and neither `do-not-merge` nor `manual-review` labels.

New locked package paths and transitive major changes are held for review. This
keeps the unattended path small; a held update remains visible as an ordinary PR.
The guard rechecks head and base immediately before a SHA-bound squash merge,
merges at most one update per run, and respects branch protection. It never
checks out a dependency PR, installs its packages, or executes its code with a
write-capable token. Other branches must rebase and pass their checks again.

## Repository setup

After reviewing and publishing the workflows, configure a GitHub App installed
only on this repository. Store its client ID as `MAINTENANCE_APP_CLIENT_ID` and its private
key as the Actions secret `MAINTENANCE_APP_PRIVATE_KEY`. The app needs contents
and pull-request write access, Actions/checks read access, and workflows write
access for action-pin updates. Do not grant branch-protection bypass. Each job
requests only its required permissions; tokens are short-lived and revoked by
the token action.

The app token is intentional: merges made with the built-in `GITHUB_TOKEN` do
not trigger normal push workflows. App-authored merges preserve ControlCurrent's
exact-main CI, CodeQL and Pages chain. See the
[workflow triggering rules](https://docs.github.com/en/actions/how-tos/writing-workflows/choosing-when-your-workflow-runs/triggering-a-workflow).

Keep strict required checks for `verify`, `browser` and `analyse`, and add
`review` from the dependency-review workflow. Keep protection enforced for
administrators, no force pushes, and the separate `github-pages` approval gate.
Run the auto-merge workflow in dry-run mode before setting
`DEPENDENCY_AUTOMERGE=true`. Native repository auto-merge need not be enabled:
the guard performs only already-verified merges through the normal merge API.
Setting the variable to `false` stops future automated merges.

These repository settings and credentials are external configuration. Source
files alone do not establish that they are enabled.

## Browser-source updates

The weekly source refresh installs exact current BCD and Web Platform Features
releases with lifecycle scripts disabled, generates the selected subset and
appends its change history. Its semantic summary is retained in the workflow
summary. The preparation job has read-only repository access and runs complete
verification, dependency audit, signature verification and Chromium/accessibility
tests before transferring five bounded JSON files.

A separate job, without project installation, checks the base SHA, file hashes,
source identities, registry origins, licence and dependency boundaries before
opening or updating `maintenance/browser-sources`. The artifact is confined to
the same workflow run and attempt. The app token triggers ordinary PR checks.
Without an app, the job can prepare the result but cannot open a PR.

Source changes require review and are excluded from unattended merging. WPT
results and their separately reviewed source revisions are not refreshed by this
job. They remain explicit retained observations, not live browser results.
There are no runtime fetches and no collection from target sites.

For a local source-only refresh, start with a clean checkout and run:

```sh
npm run source:update
npm run verify
npm audit --audit-level=high
npm audit signatures
npm run test:e2e
```

## Compatibility and temporary constraints

TypeScript remains on 6.0.x because the current typescript-eslint peer range is
below 6.1 and Astro's checker supports TypeScript 5/6. Node type definitions stay
on 24.x for the supported compatibility floor; hosted verification uses the
pinned Node 26 LTS release. Do not force incompatible peer dependencies.

Astro 7.5.6 uses SVGO 4.1.0, whose declared selector dependencies retain reported
css-what/domutils issues. Two overrides are scoped only to SVGO: css-select 7.0.0
and css-what 8.1.0. The new selector graph resolves domutils 4.1.2. These packages
use ESM and require Node 20.19 or later, which the project supports; SVGO already
uses ESM and the retained `is`, `selectAll`, `selectOne` and `parse` APIs. Focused
SVG optimisation tests cover the custom XML adapter, style inlining and current
brand asset, alongside the normal build and browser tests. Review and remove
these overrides when SVGO's own dependency ranges include fixed releases. They
are not blanket overrides across the application.

The CLI-only Sigstore packages remain excluded from the browser build. The
verifier reads the pinned trust target from the installed package, checks its
reviewed digest, and never starts a network trust refresh, signing or publication
flow. Trust-root and verifier changes require separate review even when their
version increment is small.
