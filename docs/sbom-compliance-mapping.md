# OOD SBOM Pipeline — Compliance Control Mapping

**Date:** 2026-07-23
**Status:** Draft — evidence current as of the `sbom-pipeline` branch. Rows
marked *pending native CI run* are satisfied by design and demonstrated against
a synthetic/emulated build; they are confirmed once the pipeline runs a full
package build on OSC's native x86_64 GitLab CI.
**Companion:** [`sbom-build-pipeline-design.md`](sbom-build-pipeline-design.md)

## Purpose

The design doc names a compliance mapping as the output of the security/NIST
review. This is that mapping: for each control the design commits to, it states
the requirement, how this pipeline satisfies it, where the evidence lives, and
whether the evidence exists now or waits on a full production build.

Scope is deliberately narrow — only the controls the design references. Controls
the pipeline touches but does not claim are collected under *Adjacent
considerations* at the end, not asserted here.

## How to read the status column

- **Evidenced now** — demonstrated by code and tests on the branch, and by the
  end-to-end harness run (real GPG signing, real `verify-sbom`, real generated
  document from OOD's actual manifests).
- **Pending native CI run** — the mechanism is implemented and unit-tested, but
  the specific evidence it produces (e.g. a hash binding the *shipped* bytes)
  only exists after a full package build on native x86_64. Flip to *evidenced*
  and cite the pipeline run when that lands.

## Control mapping

### NIST SSDF (SP 800-218)

| Control | Requirement | How this pipeline satisfies it | Evidence | Status |
|---|---|---|---|---|
| **PS.3.2** | Collect and share provenance data for all components of each software release (e.g. an SBOM). | A signed CycloneDX 1.6 SBOM is generated per release package, enumerating the `ondemand` subject, its rpm siblings, and the app gem/npm dependency tree, each tagged with its origin (`ood:source` = `rpm` / `gem-lockfile` / `npm-lockfile`). | `lib/ood_packaging/sbom.rb` (`generate!`, `merged_document`); real document with 231 real components reviewed. | Evidenced now (structure + inventory); **full component set** pending native CI run. |
| **PS.3.1** | Archive and protect each release's integrity-verification data. | Each SBOM binds the SHA-256 of the package(s) it describes (`ood:artifact:sha256` property plus `metadata.component.hashes`), and ships beside the package through the existing `release.py` publish step. | `sbom.rb` `bind_artifact_sha!`; design §"Signing and artifact binding". | Evidenced now (binding mechanism); **hash of shipped bytes** pending native CI run. |
| **PS.2** | Provide a mechanism for verifying the integrity of each release. | Each SBOM is GPG-signed with the same key that signs the OOD RPMs, producing a detached `.asc`. A consumer-side verifier (`bin/verify-sbom`) checks the signature, pins the signer fingerprint, and confirms every on-disk rpm is covered by a matching bound hash. | `sbom.rb` `sign!` / `assert_signing_key!`; `sbom_verifier.rb` `verify!`; verifier + producer specs; harness signed/verify battery. | Evidenced now. |

### NIST SP 800-53 Rev 5

| Control | Requirement | How this pipeline satisfies it | Evidence | Status |
|---|---|---|---|---|
| **SR-4 (Provenance)** | Document and maintain provenance of software components. | Per-component provenance is explicit in the document: rpm siblings carry `pkg:rpm` purls and `ood:source=rpm`; app dependencies carry `pkg:gem` / `pkg:npm` purls and lockfile-source tags; the subject records manufacturer (Open OnDemand) and a `build` lifecycle phase. | `sbom.rb` (`merged_document`, `lifecycles`, `SBOM_MANUFACTURER`); real document review. | Evidenced now (provenance model); **full-tree provenance** pending native CI run. |

### CISA SBOM guidance

| Item | Requirement | How this pipeline satisfies it | Evidence | Status |
|---|---|---|---|---|
| **Generation context** | Distinguish build-time SBOMs from after-the-fact ones (CISA 2025 draft minimum-elements "Generation Context"). | The document emits `metadata.lifecycles: [{phase: build}]`; the design doc is explicit that the *method* is analyzed/source-blended produced during the build, and does not overclaim pure build-graph fidelity. | `sbom.rb` `lifecycles`; design §"A precise note on SBOM type". | Evidenced now. |

## Verification evidence summary

The integrity claims above were exercised end-to-end, not just unit-tested, by a
harness that runs the real generator and the real `verify-sbom` inside the
SBOM-enabled buildbox image:

- Valid signed SBOM verifies; a tampered rpm, an unlisted rpm (omission), and a
  wrong pinned fingerprint each fail closed.
- Unpinned verification fails closed unless the explicit `--allow-unpinned`
  escape hatch is passed; the producer symmetrically refuses to sign unpinned.
- Running the pipeline against real inputs surfaced four defects since fixed on
  the branch (pin-variable forwarding, producer fingerprint normalization,
  missing `npm` in the buildbox image, and the verifier mis-treating gem/npm
  components as rpms) — recorded here because "the control was validated by
  running it, and running it found and fixed real gaps" is itself the evidence
  PS.2 asks for.

## Pending native CI run — the checklist to close

When the pipeline first runs a full package build on OSC's native x86_64 GitLab
CI, confirm and flip these rows to *evidenced*, citing the pipeline job:

- [ ] **PS.3.2 full component set** — the SBOM enumerates the complete app
  dependency tree (all app roots, full transitive npm), not the Dashboard + My
  Jobs subset scanned in the preview.
- [ ] **PS.3.1 shipped-byte hash** — `ood:artifact:sha256` binds the SHA-256 of
  the actually-shipped signed rpm bytes.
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
