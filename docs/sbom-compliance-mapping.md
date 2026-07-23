# OOD SBOM Pipeline — Compliance Control Mapping

**Date:** 2026-07-23
**Status:** Draft — evidence current as of the `sbom-pipeline` branch. Each row
distinguishes what is *evidenced in the repo* from what was *demonstrated in a
review harness but not yet committed* and what is *pending a native CI run*. Two
repo prerequisites (commit the signing/verify harness; teach `release.py` to
publish the SBOM) are listed in the checklist and should be closed before
sign-off.
**Companion:** [`sbom-build-pipeline-design.md`](sbom-build-pipeline-design.md)

## Purpose

The design doc names a compliance mapping as the output of the security/NIST
review. This is that mapping: for each control the design commits to, it states
the requirement, how this pipeline satisfies it, where the evidence lives, and
how far along that evidence is.

Scope is deliberately narrow — only the controls the design references, and only
where the pipeline genuinely implements them. The design doc's original prose
also cited **PS.3.1** (secure archival/retention of release files); that control
is about *retaining* release artifacts and supporting data, which this pipeline
does not implement — binding a hash at build time is an integrity-mechanism
(PS.2) and provenance (PS.3.2) activity, not archival. PS.3.1 is therefore
deliberately **not** claimed here. Controls the pipeline touches but does not
claim are collected under *Adjacent considerations* at the end.

## How to read the status column

- **Evidenced in repo** — demonstrated by code and tests committed on the
  branch. For the assembly/dedupe/graph/hash-binding logic this is real unit
  and fixture evidence against captured tool output; the fixtures are the real
  cyclonedx/syft output, and the Ruby logic runs for real against them.
- **Demonstrated, not yet committed** — exercised end-to-end in a developer
  harness during review (real GPG signing, real `verify-sbom` against real rpms
  and a throwaway key, tamper/omission/wrong-key/unpinned battery), which is how
  the four defects below were found. That harness is not in the tree: every
  committed gpg interaction is stubbed and the `:integration` real-tool spec is
  a deliberate `skip`. So this is credible engineering evidence but a reviewer
  cannot re-run it from the repo yet. Committing the harness (or wiring it into
  CI) is the action that turns this into *evidenced in repo*.
- **Pending native CI run** — the mechanism is implemented and unit-tested, but
  the specific evidence it produces (e.g. a hash binding the *shipped* bytes,
  the full component tree, signing with the real release key) only exists after
  a full package build on native x86_64. Flip to *evidenced* and cite the
  pipeline run when that lands.

## Control mapping

### NIST SSDF (SP 800-218)

| Control | Requirement | How this pipeline satisfies it | Evidence | Status |
|---|---|---|---|---|
| **PS.3.2** | Collect and share provenance data for all components of each software release (e.g. an SBOM). | A signed CycloneDX 1.6 SBOM is generated per release package, enumerating the `ondemand` subject, its rpm siblings, and the app gem/npm dependency tree, each tagged with its origin (`ood:source` = `rpm` / `gem-lockfile` / `npm-lockfile`). The subject's SHA-256 is bound into the document (`ood:artifact:sha256` + `metadata.component.hashes`) so the provenance is tied to a specific artifact. | `lib/ood_packaging/sbom.rb` (`generate!`, `merged_document`, `bind_artifact_sha!`); real document with 231 real components reviewed. | Evidenced in repo (structure + inventory + hash binding); **full component set** pending native CI run. |
| **PS.2** | Provide a mechanism for verifying the integrity of each software release. | Each SBOM is GPG-signed with the same key that signs the OOD RPMs, producing a detached `.asc`. A consumer-side verifier (`bin/verify-sbom`) checks the signature, pins the signer fingerprint (fail-closed on both ends), and confirms every on-disk rpm is covered by a matching bound hash. The binding of the artifact SHA-256 (see PS.3.2) is what makes the signature meaningful — it prevents a signed SBOM being lifted onto a different artifact. | `sbom.rb` `sign!` / `assert_signing_key!`; `sbom_verifier.rb` `verify!`; verifier + producer specs (signature gate stubbed). | **Mechanism** evidenced in repo (pinning, fail-closed, coverage logic, all unit-tested); **live signing + verify round-trip** demonstrated in a review harness, not yet committed; **in-CI signing with the real release key** pending native CI run. |

### NIST SP 800-53 Rev 5

| Control | Requirement | How this pipeline satisfies it | Evidence | Status |
|---|---|---|---|---|
| **SR-4 (Provenance)** | "Document, monitor, and maintain valid provenance" of systems, components, and associated data. | The pipeline addresses **document + maintain**: per-component provenance is explicit — rpm siblings carry `pkg:rpm` purls and `ood:source=rpm`; app dependencies carry `pkg:gem` / `pkg:npm` purls and lockfile-source tags; the subject records manufacturer (Open OnDemand) and a `build` lifecycle phase, regenerated each release. It does **not** address the **monitor** limb (ongoing provenance/vuln monitoring) — that is the RV/vulnerability-response work the design doc defers (see Adjacent considerations). | `sbom.rb` (`merged_document`, `lifecycles`, `SBOM_MANUFACTURER`, `tag_source!`); real document review. | Evidenced in repo (document + maintain provenance model); **full-tree provenance** pending native CI run; **monitor limb** out of scope (deferred to RV). |

### CISA SBOM guidance

| Item | Requirement | How this pipeline satisfies it | Evidence | Status |
|---|---|---|---|---|
| **Generation context** | Distinguish build-time SBOMs from after-the-fact ones (CISA 2025 *draft* minimum-elements "Generation Context"). | The document emits `metadata.lifecycles: [{phase: build}]`; the design doc is explicit that the *method* is analyzed/source-blended produced during the build, and does not overclaim pure build-graph fidelity. | `sbom.rb` `lifecycles`; design §"A precise note on SBOM type". | Evidenced in repo. |

## Verification evidence — what exists, and where

Two distinct layers of evidence back the integrity claims, and they should not
be conflated:

**Committed in the repo (a reviewer can run these):** the assembly, dedupe,
dependency-graph, and hash-binding logic is exercised by fixture-driven specs
against captured real cyclonedx/syft output, and the verifier's coverage /
tamper / omission / fingerprint-pinning logic is unit-tested. The signature gate
itself is stubbed in these specs (no keyring in the hermetic test env), and the
`:integration` "full real-tool pipeline" spec is a deliberate `skip`.

**Demonstrated in a review harness (not yet committed):** during review the full
path was run end-to-end inside the SBOM-enabled buildbox image — real rpms built,
payload extracted, cyclonedx/syft run, the document signed with a throwaway GPG
key, and `bin/verify-sbom` run against it:

- Valid signed SBOM verified; a tampered rpm, an unlisted rpm (omission), and a
  wrong pinned fingerprint each failed closed.
- Unpinned verification failed closed unless the explicit `--allow-unpinned`
  escape hatch was passed; the producer symmetrically refused to sign unpinned.
- That run surfaced four defects since fixed on the branch (pin-variable
  forwarding, producer fingerprint normalization, missing `npm` in the buildbox
  image, and the verifier mis-treating gem/npm components as rpms — all
  verifiable in git history).

The four fixes are committed and unit-tested; the harness that *found* them is
not in the tree. So "validated by running it" is true of this review, but a
reviewer cannot reproduce it from the repo. Committing the harness (or the
equivalent CI job) is a prerequisite listed below.

## Prerequisites and pending items — the checklist to close

**Repo prerequisites (before or alongside sign-off):**

- [ ] **Commit the live signing + verify harness** (or an `:integration` job
  that runs it), so PS.2's round-trip becomes reproducible evidence rather than
  a one-off review run.
- [ ] **Teach `release.py` to publish the SBOM.** As written, `release.py` picks
  up upload files strictly by extension (`.rpm`, `.src.rpm`, `.deb`); a
  `.cdx.json` / `.cdx.json.asc` matches none and is silently dropped, so the
  SBOM does **not** currently ship through the publish path. This must be added
  before any "the SBOM ships beside the package" claim holds.

**Pending native CI run** — when the pipeline first runs a full package build on
OSC's native x86_64 GitLab CI, confirm and flip these, citing the pipeline job:

- [ ] **PS.3.2 full component set** — the SBOM enumerates the complete app
  dependency tree (all app roots, full transitive npm), not the Dashboard + My
  Jobs subset scanned in the preview.
- [ ] **PS.3.2 shipped-byte hash** — `ood:artifact:sha256` binds the SHA-256 of
  the actually-shipped signed rpm bytes (here it binds placeholder rpm bytes).
- [ ] **SR-4 full-tree provenance** — provenance tags cover the complete
  component set, and the syft file-catalog pass contributes real cross-check
  evidence over the true payload tree.
- [ ] **PS.2 in-CI signing** — signing runs with OSC's real release key on the
  CI runner (not a local test key), with `OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT`
  pinned by protected CI configuration.

## Adjacent considerations (not claimed above)

Surfaced while writing this mapping; noted so they are on the record, not folded
into the core claims:

- **Deep transitive libraries** (e.g. the OpenSSL compiled into
  `ondemand-nginx`) are not visible from the package payload, so a CVE there is
  not discoverable from the SBOM alone. This is a known scope limit already in
  the design doc's open questions, and it bounds any completeness claim under
  PS.3.2 / SR-4.
- **Vulnerability response SLA** (SSDF RV practices) — an SBOM is the inventory
  a vulnerability-response process consumes, but the response SLA itself is a
  separate commitment the design doc flags as an open question. If a formal RV
  mapping is wanted, it belongs in its own doc rather than here.
- **Build-provenance / SLSA** — a cosign attestation (design doc "Optional
  extensions") would add machine-verifiable build-identity provenance beyond the
  GPG signature. Out of scope for the current pipeline; a candidate for a future
  provenance-focused mapping if OOD pursues SLSA alignment.
