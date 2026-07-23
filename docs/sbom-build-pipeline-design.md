# Open OnDemand SBOM Generation in the Build Pipeline — Design

**Date:** 2026-07-12
**Revised:** 2026-07-14
**Status:** Draft for review (Matt Konda, security/NIST review)

## Purpose

Generate a credible, signed, correctly-scoped SBOM for each Open OnDemand
release package, produced as part of the actual package build. This gives OOD
and its downstream consumers a verifiable bill of materials for what OOD ships,
built on the team's existing SBOM groundwork (Travis's syft/CycloneDX work
established that this produces good output for OOD).

This is a supply-chain and credibility feature, scoped to what OOD distributes
and is responsible for — not a general-purpose scan of a deploying site's system.
It supports NIST SSDF (SP 800-218) **PS.3.2** (collect and share provenance data
for all components of each release, e.g. in an SBOM) and **PS.3.1** (archive
integrity data); the signing sub-step supports **PS.2** (provide a mechanism for
verifying release integrity).

## Why the SBOM lives in the build pipeline

An SBOM describes one distributed artifact and its dependency tree (SPDX
`DESCRIBES`; CycloneDX's single `metadata.component`). The artifacts OOD
distributes are its RPM/DEB packages (and, separately, container images). The
base OS a site installs OOD onto is chosen by the site, not shipped by OOD.
CISA's SBOM Types taxonomy captures this distinction: OOD's package is the
subject of a **Build** SBOM (its own contents), while the installed OS is
captured in the operator's own **Deployed** SBOM. So the base OS is out of scope
for OOD's SBOM — this is our inference from the type definitions, not a phrase
CISA states, but it follows directly from them.

The authoritative place to describe a shipped package is where it is built. OOD
packages are built by a `rake package:build` task in `OSC/ondemand-packaging`,
running per-distro in Docker build boxes on GitLab CI, and are GPG-signed today.
There is no SBOM step there currently. Generating the SBOM in the build — rather
than re-creating or scanning artifacts elsewhere — means it describes the exact
bytes that ship, and records a build-phase generation context (emitted in
`metadata.lifecycles` as `build`; the CISA 2025 *draft* minimum elements add a
"Generation Context" field distinguishing build-time from after-the-fact SBOMs).

**A precise note on SBOM type.** This runs at build time, but its *method* is to
extract the finished package payload and scan it (lockfiles plus a `syft`
file-catalog pass over the unpacked tree). By CISA's taxonomy that is closest to
an **Analyzed** SBOM (post-build inspection of an artifact) blended with the
**Source** signal the lockfiles provide, produced during the build rather than a
capture of the build graph itself. We label the lifecycle phase `build` because
that is when and where it is generated and signed, but we do not claim the deeper
build-graph fidelity a pure Build SBOM would carry — e.g. a dependency compiled
into a sibling binary (OpenSSL inside `ondemand-nginx`) is not visible to a
payload scan. The honest framing is "a signed, artifact-bound component SBOM
generated at build time by payload analysis," and the document says so in its own
metadata rather than relying on this prose.

## Scope

**In scope:** for each released distro build, one SBOM covering the whole OOD
package set — the top-level `ondemand` package as the subject, its `ondemand-*`
sub-packages as components (Nginx, Ruby, Passenger, Node.js, Apache, runtime,
gems), and the application-level gem/npm dependencies. Not the base OS.

**Terminology note:** throughout this document, "package set" refers to the
complete set of packages that constitute a working OOD installation — the
top-level `ondemand` package plus its seven required `ondemand-*` siblings.
This is analogous to the concept of a dependency closure in functional package
management.

**Multiplicity:** the SBOM is per (package set × distro × arch). The sets
differ across distros (bundled binary versions and natively-compiled gems vary),
so these are genuinely different artifacts, not copies. Each is generated inside
its own per-distro build box, signed, and published independently.

**Related, separate artifact (later):** OOD also distributes container images
(demo container; interactive-app containers). Those are their own artifacts and
warrant their own whole-image SBOMs (where the base image *is* part of what OOD
ships, so it is in scope). CycloneDX's BOM-Link mechanism can cross-reference
the container SBOM to the package SBOM to avoid duplicating component data.
A parallel follow-on, not built in this first step.

**Explicitly not OOD's:** a full installed-host / deployed-system SBOM including
the site's OS. The deploying site produces that themselves.

## Design

### The package set and how one SBOM is assembled

OOD does not ship as a single RPM. The top-level `ondemand` package `Requires` a
set of siblings that carry the bundled runtime: `ondemand-nginx`, `ondemand-ruby`,
`ondemand-passenger`, `ondemand-nodejs`, `ondemand-apache`, `ondemand-runtime`,
`ondemand-gems`. The complete bill of materials spans that set, so a single
SBOM is assembled from three sources and merged:

1. **Subject** — the `ondemand` package is the SBOM's `metadata.component`
   (version from its RPM header).
2. **Bundled components** — enumerate the set programmatically with
   `rpm -qRp` on the top package; each `ondemand-*` sibling becomes a component
   with its version taken from its RPM header (verified: this yields
   `ondemand-nginx 1.28.0`, `ondemand-ruby 4.2.0`, `ondemand-passenger 6.1.2`,
   etc.). The RPM header is the authoritative version source for these compiled
   components, which have no lockfile.
3. **Application dependencies** — extract the `ondemand` package's payload and
   generate the gem/npm tree from the lockfiles it ships (`Gemfile.lock`,
   `package.json`) using the CycloneDX language tools `cyclonedx-ruby` (which
   writes CycloneDX 1.1 XML that is converted to JSON with `cyclonedx-cli`) and
   `cyclonedx-npm`, with `syft` scanning the extracted tree as a cross-check.

These are assembled into one CycloneDX document directly in Ruby (`merged_document`):
`ondemand` as the subject, the siblings as components, and the gem/npm/`syft`
dependencies deduped into the top-level component list with a `dependencies`
graph. `cyclonedx-cli merge` was the original plan, but direct assembly is what
ships — it is what makes precedence-aware dedupe (lockfile authoritative over
`syft`), per-component provenance, and the honest root-only subject dependency
graph possible, none of which a blind `merge` provides. `cyclonedx-cli` is still
used, for the XML→JSON conversion of `cyclonedx-ruby`'s output and for the
blocking schema `validate` before signing. Generation context = build (recorded
in `metadata.lifecycles`).

The equivalent DEB package set (`Depends`) is enumerated the same way using
`dpkg-deb --info` for package metadata and `dpkg -I` for dependency
enumeration. DEB payloads use standard ar/tar compression, so the extraction
path is expected to be simpler than the RPM/zstd case described below — but this
is not yet verified against a real OOD `.deb`, so it stays in "still to prove."

### Component identifiers

All components in the SBOM must carry **Package URLs (purls)** as their unique
identifiers (e.g. `pkg:gem/rails@7.1.3`, `pkg:npm/express@4.18.2`,
`pkg:rpm/ondemand-nginx@1.28.0`). Purls are the de facto standard for
machine-actionable component identification, supported natively by both
CycloneDX and SPDX, and required by vulnerability correlation tools
(Dependency-Track, GUAC, OSV). syft and the CycloneDX language tools generate
purls automatically; the assembly step must preserve them.

### NTIA minimum elements coverage

The SBOM output must satisfy all seven NTIA Minimum Elements for an SBOM (2021),
which remain the baseline most consumers check against. Each element below maps
to a field the assembled document actually emits:

| NTIA Field | How it is emitted |
|---|---|
| Supplier Name | `supplier.name` on the RPM-layer components (the subject and its siblings), read from the RPM `Vendor` header. **Partial by layer:** the language-dependency components (the gems and npm packages from the lockfile/`syft` scans) carry no supplier — `cyclonedx-ruby`'s 1.1 output and `syft`'s file catalog do not emit one, and a gem's "supplier" is genuinely ambiguous. Complete for the RPM layer, absent for the language-dependency layer. See the honesty note below |
| Component Name | `component.name` — RPM/DEB package name; lockfile entries |
| Version String | `component.version` — RPM header; lockfile versions |
| Unique Identifier | `component.purl` (Package URL) per component |
| Dependency Relationship | top-level `dependencies` graph of `ref → dependsOn` edges. The subject dependsOn its rpm siblings and the *roots* of the bundled app dependency trees (not every transitive package — that would falsely assert ~500 transitive gems as direct dependencies of `ondemand`); `syft`'s own inter-component edges (normalized to bare-purl refs so they survive dedupe) supply the depth below those roots. Refs are pruned to ones that resolve, so the graph never dangles. Not the nested-`components` tree, which models sub-components, a different thing |
| Author of SBOM Data | `metadata.authors` and `metadata.manufacturer`, set to the OOD project |
| Timestamp | `metadata.timestamp` — build time |

Honesty note on two of these elements. **Supplier** is complete only for the eight RPMs; the several hundred language-dependency components have none, so a reviewer sampling a random gem will find no supplier — that is a real, inherent limitation of the upstream scanners, disclosed here rather than papered over. **Dependency relationships** are as deep as `syft`'s payload scan resolves; a dependency compiled into a binary (for example OpenSSL statically linked into `ondemand-nginx`) is invisible to a payload scan and therefore absent from the graph, so the graph conveys the resolvable app-dependency structure, not a complete build-graph.

Each top-level component carries a stable `bom-ref` so it can be a target in the
dependency graph, and an `ood:source` property recording which scanner asserted
it (`rpm`, `gem-lockfile`, `npm-lockfile`, or `syft`) so a consumer can tell an
authoritative lockfile entry from a `syft` file-catalog rediscovery. Where a
lockfile tool and `syft` report the same component, the lockfile entry is kept as
authoritative and any CPE `syft` found is carried onto it. npm project roots that
ship without scan evidence (no lockfile, no `node_modules`) are skipped and
recorded in `metadata.properties` as `ood:skipped:npm-no-evidence`, so the SBOM
discloses that blind spot rather than presenting as exhaustive.

### A verified extraction detail that matters

Pointing `syft` at an un-installed `.rpm` returns only the package header (one
component), not the contents — so the payload must be extracted first. OOD's RPMs
use zstd payload compression, which a stock base image's `rpm2cpio` does not
decompress (it silently extracts nothing); `rpm2archive` does. Against a real
`ondemand-4.2.1` RPM, extracting with `rpm2archive` then scanning the tree (file
cataloging off) yields a clean ~500-component SBOM of the actual gems and npm
packages, versus 1 component scanning the raw archive. The shipped package also
contains the `Gemfile.lock`/`package.json` used above.

### syft configuration

`syft` (Anchore) is the scanner. File cataloging must be disabled
(`--select-catalogers "-file"`). Left on, syft emits every file as its own
component (tens of thousands of entries, ~97% noise); disabled, the output is
the actual packages with versions and identifiers. Where syft and the lockfile
tools both report a component, the lockfile version is authoritative and syft
output is used to flag anything the lockfiles miss.

### Validation gate

Before signing, the generated SBOM must pass schema validation via
`cyclonedx-cli validate --fail-on-errors`. This is a blocking step in the
pipeline — a malformed SBOM must not be signed and published. What this gate
does and does not check is worth stating precisely:
- It confirms the document is **valid CycloneDX JSON against the 1.6 schema**:
  well-formed structure, correct field types, no schema violations (e.g. the
  dependency-graph refs must resolve, which is why unresolved `syft` edges are
  pruned before assembly).
- It does **not** enforce NTIA completeness. purls, `dependencies`, `supplier`,
  and `authors` are all *optional* in the CycloneDX schema, so "passes
  validation" is not the same as "is NTIA-complete." The NTIA elements are
  satisfied by how the document is assembled (see the coverage table above), not
  by the validation gate. Read the gate as "structurally sound and signable,"
  not "complete."

### Format

**CycloneDX** as the primary (and, for this phase, only) format: it has a native
single `metadata.component` subject, a hierarchical components tree that fits
the package-set-plus-nested-deps shape, and a native `lifecycles` field carrying
the SDLC/generation context that maps onto the CISA 2025 draft. Versions:
CycloneDX 1.6 is ECMA-424 1st ed. (2024); 1.7 is ECMA-424 2nd ed. (2025) and
current — emit whichever the tooling defaults to and record it. No federal
guidance mandates a specific format.

### Signing and artifact binding

Each SBOM document is **GPG-signed with the same key that already signs the OOD
RPMs** — reusing a key and trust chain OOD's consumers already verify, needing no
new infrastructure, and supporting SSDF PS.2. A detached signature (`.asc`) is
produced per SBOM document.

Critically, the SBOM must **bind to the artifact it describes**: it records the
SHA-256 of the exact package(s) it covers. Without this binding a signed SBOM
could be lifted onto a different artifact, so the binding is what makes the
signature meaningful.

### Key management

The GPG key used to sign SBOMs is the same key already used to sign OOD's RPM
packages. Key management considerations for this design:

- **Key location:** the signing key must be available inside the build
  environment (Docker build box on GitLab CI). Today, the RPM signing step
  already has access to this key — the SBOM signing step should use the same
  access mechanism rather than introducing a second key-injection path.
- **Key scope:** one key signs both the package and the SBOM. This is
  intentional — it asserts that the same entity that built and signed the
  package also vouches for the SBOM's accuracy. A separate SBOM-only key would
  weaken this assurance (the consumer would need to trust two keys instead of
  one) and add key-management overhead.
- **Key rotation:** when the RPM signing key is rotated, the SBOM signing key
  rotates with it, since they are the same key. The rotation procedure should
  be updated to document that both RPMs and SBOMs are signed with this key.
- **Secret storage:** the private key should reside in GitLab CI's protected
  variable store (or equivalent secret management), never in the repository.
  The prototype (running locally in Docker) can use a test key; the production
  pipeline uses the real signing key via CI secret injection.
- **Key-identity guard:** because a test key and the real release key both sign
  cleanly, the signing step surfaces the resolved key identity and, when
  `OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT` is set, hard-fails if the loaded key's
  fingerprint does not match it. Production CI should pin that fingerprint so a
  stray test key cannot silently sign a published SBOM; unset (local/prototype)
  it only warns, so a test key still works.
- **Public key distribution:** OOD's published signing key (already distributed
  for RPM verification) is the same key consumers use to verify SBOM signatures.
  The SBOM verification documentation should reference this existing key rather
  than establishing a separate trust path.

### SBOM naming and discovery

For each release, per distro/arch, the SBOM and its signature are published
alongside the packages in the yum/apt repos using a predictable naming
convention:

```
ondemand-4.2.1-1.el9.x86_64.rpm
ondemand-4.2.1-1.el9.x86_64.cdx.json
ondemand-4.2.1-1.el9.x86_64.cdx.json.asc
```

The `.cdx.json` suffix follows the CycloneDX community convention. The
naming mirrors the package filename so a consumer can locate the SBOM for
any package they have fetched, enabling automated retrieval.

### Consumer / verification story

A consumer verifies with the `bin/verify-sbom` helper, which **fails closed** and
in this order: (1) verify the detached `.asc` signature with `gpg`, and — when the
consumer pins the expected fingerprint (`--fingerprint` or
`OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT`) — require the signer's key to match it, so
a signature from any other key in the keyring is rejected, not merely present. Until
the signature is trusted the document is not parsed, since the hashes inside an
unsigned document are attacker-controlled. (2) Enumerate the `ondemand*.rpm` files
actually on disk and fail if any is **not** covered by a bound, matching hash — so an
unlisted or removed-then-swapped artifact is caught, not just a swapped one that keeps
its SBOM entry. (3) Match every bound hash (subject in `metadata.component.hashes`
plus the `ood:artifact:sha256` property, each sibling in its component's `hashes`)
against the bytes on disk. Any failure on any step exits non-zero; a malformed
document or a missing `gpg` fails closed rather than crashing. Note this is a
detached-file verification, distinct from `rpm --checksig`. The pipeline itself also
re-verifies the SBOM's own signature in its sanity step (the same way it re-verifies
RPM signatures with `rpm -K`), so a silent signing failure fails the build rather
than shipping an unsigned SBOM.

The verifier's coverage check is scoped to `ondemand*.rpm` — the subject and its
siblings, which is the exact set the SBOM attests. It will flag an unaccounted-for
`ondemand-*` rpm in the directory, but it does not police rpms outside that
namespace: a consumer must not read a green result as "every file in this directory
is attested," only "the ondemand package set is intact." Do not co-locate unrelated
rpms in the verification directory and assume they are covered.

The trust boundary the verifier does **not** cross: it confirms the signed SBOM
faithfully describes the RPMs on disk, but it cannot attest that the SBOM's contents
are *accurate* — the gem/npm metadata originates in upstream lockfiles, so a signed
SBOM vouches that these are the components the scanners found, not that an upstream
dependency is itself trustworthy.

### Pipeline failure mode

SBOM generation and validation are **blocking gates** in the build pipeline. If
either fails, the build fails — a package must not ship without its SBOM. This
is a deliberate choice: an SBOM that is sometimes present and sometimes absent
provides weaker assurance than one that is always present, and consumers who
build automation around SBOM verification need to rely on its availability.

The build pipeline should treat SBOM failures the same way it treats RPM
signing failures: investigate and fix, not skip and ship.

## Vulnerability monitoring and downstream SLA

The SBOM tells consumers *what* is in OOD. A related but distinct question is:
**does OOD monitor for and communicate vulnerabilities in those components, and
what is the response commitment?**

This section captures the questions that should be answered as part of or
alongside this effort:

- **Monitoring:** Does the OOD project actively scan its released SBOMs against
  vulnerability databases (NVD, OSV, GitHub Advisory Database) on an ongoing
  basis, or is vulnerability discovery left to downstream consumers?
- **Notification:** When a vulnerability is found in a component OOD ships, how
  are consumers notified? Options include security advisories, mailing lists,
  or publishing VEX (Vulnerability Exploitability eXchange) documents alongside
  the SBOM. CycloneDX 1.4+ natively supports a `vulnerabilities` section; a
  companion VEX document is the more common pattern for ongoing updates.
- **Response SLA:** What is the target time from vulnerability disclosure to
  patched release for components OOD bundles? This differs by component type:
  - *Application dependencies* (gems, npm packages): typically updated by
    bumping the lockfile and rebuilding.
  - *Bundled binaries* (nginx, ruby, passenger, node.js): require a rebuild
    of the bundled binary package, which is a heavier lift.
- **Scope boundary:** OOD's vulnerability response covers components it ships.
  Vulnerabilities in the deploying site's base OS are the operator's
  responsibility, consistent with the SBOM scope boundary above.

These questions should be resolved and documented alongside the SBOM feature
so that the SBOM serves as the foundation for a complete vulnerability
management story, not just an inventory.

## Signing key trust model

The SBOM's integrity guarantee reduces to the integrity of the GPG signing key
and the environment that holds it. What the code enforces, and what it must
assume about the environment, are worth stating separately.

**What the code enforces.** Both ends of the pipeline are pinned to a key
fingerprint and fail closed without one:

- *Producer* (`Sbom#assert_signing_key!`): before signing, the loaded key's
  fingerprint must match `OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT`. If no
  fingerprint is pinned, signing is refused unless
  `OOD_PACKAGING_ALLOW_UNPINNED_KEY=1` is explicitly set (a local-test escape
  hatch), so a production job that forgets to pin cannot silently sign with a
  stray key.
- *Consumer* (`SbomVerifier` / `bin/verify-sbom`): a signature that is
  cryptographically valid is still rejected unless the signer matches the
  pinned fingerprint (`OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT` or
  `--fingerprint`). Unpinned verification fails closed; `--allow-unpinned` is
  the explicit local-test escape hatch. Without pinning, "valid" would only
  mean "signed by some key in the consumer's keyring", which any key the
  consumer has ever imported could satisfy.

**What the committed GitLab CI configuration shows.** The production
`.gitlab-ci.yml` (in this repo and in `OSC/ondemand`) points
`OOD_PACKAGING_GPG_PRIVATE_KEY`/`OOD_PACKAGING_GPG_PASSPHRASE` at
`/systems/osc_certs/gpg/ondemand/` — paths on the GitLab **runner host
filesystem**, mounted read-only into build containers. So the key is
pre-provisioned on OSC-managed runner infrastructure, not stored as a CI
variable. One consequence for the fingerprint pin: if
`OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT` is added to the committed YAML,
anyone who can merge can change it — but changing the pin without also having
runner-host access to swap the key file yields a *failed* build, not a
mis-signed one, because the guard compares the pin against the key actually
loaded. Setting the pin as a protected GitLab CI variable instead would keep
it out of merge-request reach entirely; either placement fails closed.

The same CI config shows the publish path the SBOM would ride: a deploy job
runs `release.py` with an SSH key from
`/systems/osc_certs/ssh/ondemand-packaging/` (same runner-host cert tree as the
GPG key) and uploads to the OSC repo server, into a staging channel first and
then promoted to `main`. The SBOM publishes alongside the rpms through that
existing step — no new distribution mechanism, and the staging→main promotion
gives a natural hold point if an SBOM needs correction before it goes public.

**What the code assumes about the environment.** The pin is only as trustworthy
as whoever can set it, and the signature only as trustworthy as whoever can
reach the private key. Beyond what the YAML shows, these are operational
expectations to confirm with the infrastructure owners during handoff:

- The signing private key and passphrase are present only on the release build
  host(s), mounted into build containers read-only (as the existing RPM signing
  step already does), and never in the repository or CI variables readable by
  non-release jobs.
- `OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT` is set by release pipeline
  configuration controlled by release/infrastructure owners, not by anything a
  code contributor can change in a merge request. Changing the pin should
  require the same privilege as replacing the signing key itself.
- Access to the build host and to the CI configuration that sets these
  variables is limited and auditable. Logging `gpg` invocations on the build
  host to a central log/SIEM is a recommended (not required) detective control:
  the signature proves *a* holder of the key signed, and the log is what ties
  that to an authorized release run.
- Key lifetime, rotation, and revocation follow whatever policy governs the
  existing RPM signing key — the SBOM deliberately reuses that key and
  inherits its policy rather than introducing a second trust root.

## What is verified vs. still to prove

**Verified against real OOD packages this session:**
- The package set is programmatically enumerable (`rpm -qRp` lists the seven
  `ondemand-*` siblings with versions).
- Sibling RPM headers give clean bundled-binary versions (nginx 1.28.0, etc.).
- The extraction detail (rpm2archive/zstd), that syft-on-raw-RPM is insufficient,
  and that the extracted `ondemand` tree yields a clean ~500-component
  app-dependency SBOM with purls.
- OOD ships its lockfiles inside the package; the CycloneDX lockfile tools are
  current.
- The deep-transitive-lib limitation is real (nginx's linked OpenSSL is not
  visible from the package).

**Still to prove in the prototype:**
- Assembling and merging the three sources into one coherent, valid CycloneDX
  document with the correct subject/components structure (using `cyclonedx-cli
  merge` or direct JSON assembly).
- Running the lockfile tools against OOD's actual lockfiles and reconciling with
  syft output.
- The DEB package set path (`dpkg-deb`/`apt` equivalents).
- Wiring all of it, plus signing, validation, and artifact-hash binding, as a
  step in the `rake` build, per distro.
- SBOM naming convention and publication alongside packages in the repo.

## Plan / handoffs

1. **Prototype in a fork of `OSC/ondemand-packaging`.** Add the SBOM-assembly +
   GPG-signing step to the `rake` build and run `package:build` locally (it runs
   in Docker), producing a signed, artifact-bound package SBOM for the full
   package set of a real build. No production access needed to prototype. Exit
   criterion is the merged SBOM covering the full package set (not the
   single-package ~500-component result, which only proves the app layer).
2. **Adversarial review** of the prototype before relying on it.
3. **Security + NIST review** (Matt Konda). Compliance mapping output covers:
   SSDF (SP 800-218) PS.3.2 for the SBOM, PS.2 for signing; SP 800-53 Rev 5
   SR-4 for provenance; and generation context alignment with CISA guidance.
4. **Show Travis and the packaging-pipeline owner** the working change, then
   discuss moving it into the real GitLab pipeline. This touches production
   release infrastructure, so it needs their buy-in; the prototype makes that a
   concrete "here it is working against the real build" conversation.

## Open questions

- Sandbox/fork location for the prototype.
- Vulnerability monitoring and SLA commitments (see section above) — should
  these be resolved before or after the first SBOM ships?
- Container-image SBOMs: which images OOD publishes and where, to scope the
  follow-on. BOM-Link cross-referencing between package and container SBOMs.
- Whether to close the deep-transitive-library gap now (via build-recipe
  capture or binary analysis such as `ldd` inspection of bundled binaries) or
  defer it. This gap means that, for example, a CVE in the OpenSSL version
  compiled into `ondemand-nginx` would not be discoverable from the SBOM alone.
- Whether the SBOM should include a `formulation` section (CycloneDX 1.5+)
  capturing build-recipe data (compiler versions, build flags) to support
  reproducibility and deeper provenance.

## Optional extensions

These are capabilities that may add value but are not part of the initial
implementation. Each can be pursued independently after the core pipeline
ships.

### SPDX secondary format

Emit an SPDX SBOM in addition to CycloneDX, for consumers in ISO- or
license-compliance-oriented environments. The same tooling (syft) can produce
both formats. SPDX's `packageVerificationCode` provides a clean artifact-binding
hash as a complement to the SHA-256 recorded in the CycloneDX document.

If pursued, the naming convention extends:

```
ondemand-4.2.1-1.el9.x86_64.spdx.json
```

Costs: doubles the validation and publication surface; requires documenting
two verification paths. Pursue only if a specific consumer or procurement
requirement requests SPDX.

### Cosign attestation

Layer a cosign attestation (`cosign attest-blob --type cyclonedx`) using
OOD's own key or a self-hosted Sigstore instance, for a SLSA/build-identity
provenance story. This adds machine-verifiable build provenance beyond what
GPG signing provides.

Considerations:
- Public keyless Sigstore should be avoided to prevent a federal-facing
  dependency on a free public transparency service.
- GitHub-native `actions/attest-*` does not exist in GitLab, so cosign is
  the right tool if this path is pursued.
- Requires confirming that OSC's GitLab runners can support cosign tooling.
- GPG signing alone is a complete and sufficient integrity mechanism; cosign
  adds provenance metadata, not additional integrity.

### VEX companion documents

Publish Vulnerability Exploitability eXchange (VEX) documents alongside
SBOMs to communicate the known vulnerability status of shipped components.
CycloneDX supports VEX natively; CSAF-VEX is the alternative for
format-agnostic consumers. A VEX workflow depends on resolving the
vulnerability monitoring questions in the section above.

### GitLab dependency scanning (tier-dependent)

If OSC runs **GitLab Ultimate**, the built-in dependency scanning is worth
enabling as complementary source-side security coverage:

```yaml
include:
  - template: Jobs/Dependency-Scanning.v2.gitlab-ci.yml
    inputs:
      enable_static_reachability: true
```

This is distinct from the package SBOM above — it scans the source repo's
declared dependencies (and, with static reachability, flags which vulnerable
deps are actually reachable in code), rather than describing the shipped
package. It complements the package SBOM rather than replacing it, and it
requires the Ultimate tier, so confirm OSC's GitLab plan before relying on it.
On Community/other editions this is unavailable and can be ignored.

## Caveats to carry into any downstream doc

- The CISA 2025 minimum elements are a **draft** (comment period closed Oct 2025),
  so cite as directional, not binding.
- Federal SBOM mandates loosened in 2025–2026 (EO 14306; OMB M-26-05 rescinded
  M-22-18/M-23-16), moving to an agency-led, risk-based posture. The technical
  expectations here are stable; the legal mandate is not. Confirm a specific
  program's current rule before citing one.
