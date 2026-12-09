# SYS-STSF-001

![STSF — Simplified Technical Standard Formatting](.github/branding/stsf-banner.svg)

STSF is a deterministic, self-hosting system for defining technical standards, binding program behavior to those standards, and validating documents and source systems against an exact governing version.

| Package | Governing standard | License |
| --- | --- | --- |
| [7.8.43](SYS-STSF-001_v7.8.43/) | [7.8.31 / REVIEW](SYS-STSF-001_v7.8.43/std/STD-STSF-001_v7.8.31_reconstructed_REVIEW.txt) | [MIT](LICENSE.md) |

[Technical guide](docs/STSF-TECHNICAL-GUIDE_v0.1.3.md) / [Operator guide](SYS-STSF-001_v7.8.43/read%20me.txt) / [Changes](SYS-STSF-001_v7.8.43/CHANGELOG_v7.8.43.txt)

## 01 / System

![STD to PRG to SPL authority chain; CMP is governed execution](docs/diagrams/authority.svg)

STD → PRG → SPL is the authority chain. CMP operates beneath it and does not create independent authority.

| Surface | Function | Source |
| --- | --- | --- |
| STD | Requirements, interfaces and constraints | [std/](SYS-STSF-001_v7.8.43/std/) |
| PRG | Callable behavior and STD traceability | [prg/](SYS-STSF-001_v7.8.43/prg/) |
| SPL | Compiler, language semantics and reference runtime | [spl/](SYS-STSF-001_v7.8.43/spl/) |
| CMP | Context-minimized compute and payload integrity | [cmp/](SYS-STSF-001_v7.8.43/cmp/) |
| Validation | Document and source-system conformance | [stsf.py](SYS-STSF-001_v7.8.43/stsf.py) |

## 02 / Document processing

A governed document uses fifteen prescribed sections. STSF extracts intrinsic metadata and records, constructs canonical JSON and computes its SHA-256 identity. Validation evaluates structural and semantic conformance. A structurally rejected document receives no canonical hash.

```text
DOCUMENT --> PARSE --> CANONICAL AST --> JSON --> SHA-256
                          |
                          +--> DECLARED ARTIFACTS
                               (separate generation)
```

Evaluation context is excluded from intrinsic identity. See the [technical guide](docs/STSF-TECHNICAL-GUIDE_v0.1.3.md) for the full explanatory process and implementation references.

## 03 / Operator entry

Use a compatible Unix-like environment with Git and Python 3.

```sh
git clone https://github.com/rmhollid/SYS-STSF-001.git
cd SYS-STSF-001/SYS-STSF-001_v7.8.43
./stsf.py validate
./stsf.py self-test
```

Invoke the executable directly; ordinary `python3 stsf.py` is rejected by its isolated-launcher requirement.

```sh
./stsf.py validate-document FILE --mode summary
./stsf.py canonical FILE --mode audit
./spl.py check spl/examples/hello.spl
./spl.py run spl/examples/hello.spl --entry main --args '[15]'
```

Replace FILE with a governed document path. The SPL example clamps 15 to 10, prints the result and returns it. These are documented entry points, not a claim of a newly executed test.

[Operator reference](SYS-STSF-001_v7.8.43/read%20me.txt) / [SPL user guide](SYS-STSF-001_v7.8.43/spl/docs/SPL-USER-GUIDE-001_v0.1.1.txt) / [Examples](SYS-STSF-001_v7.8.43/spl/examples/)

## 04 / Machine-operable records

| Artifact | Content |
| --- | --- |
| [spec.ast.json](SYS-STSF-001_v7.8.43/artifacts/spec.ast.json) | Canonical specification |
| [requirements.index.json](SYS-STSF-001_v7.8.43/artifacts/requirements.index.json) | Requirements |
| [interfaces.index.json](SYS-STSF-001_v7.8.43/artifacts/interfaces.index.json) | Interfaces |
| [validation-rules.index.json](SYS-STSF-001_v7.8.43/artifacts/validation-rules.index.json) | Validation rules |
| [traceability.json](SYS-STSF-001_v7.8.43/artifacts/traceability.json) | Traceability |
| [artifact-manifest.json](SYS-STSF-001_v7.8.43/artifacts/artifact-manifest.json) | Artifact identity and integrity |

## 05 / Version and evidence

Package version and governing-standard version are distinct. Current conformance is exact-version only; legacy or archival documents are not current-version PASS.

| Record | Source |
| --- | --- |
| Package manifest | [MANIFEST.json](SYS-STSF-001_v7.8.43/MANIFEST.json) |
| File hashes | [MANIFEST.sha256](SYS-STSF-001_v7.8.43/MANIFEST.sha256) |
| Binding | [SOURCE_SYSTEM_BINDING.json](SYS-STSF-001_v7.8.43/SOURCE_SYSTEM_BINDING.json) |
| Build status | [VERIFICATION_EXTERNAL](SYS-STSF-001_v7.8.43/reports/current/STSF_7.8.43_BUILD_STATUS.json) |
| Historical evidence | [reports/history/](SYS-STSF-001_v7.8.43/reports/history/) |

Recorded source archive SHA-256 (not a digest of GitHub-generated archives):

```text
4863a574d053d73a1e1d1d27877744ce2a6ffb54574ac6324ce60d523fe0009a
```

The [GitHub native validation run](https://github.com/rmhollid/SYS-STSF-001/actions/runs/48325613445) completed successfully against commit `c92a16a5e16d8cd3d4bee00307a6cc0fd1e1b7a4`. Its active package tree is `bd1f336da886dc1a73e4dd259bedeeb8d0cc1a3b`. The run verified both tracked package inventories, executed native validation of v7.8.43 and preserved the [native validation output](https://github.com/rmhollid/SYS-STSF-001/actions/runs/48325613445/artifacts/16295317002) (subject to GitHub artifact retention). The build-status record remains unchanged; native validation PASS is not independent exact-version certification.

**Known review issue:** The active SPL parent standard's filename declares v0.4.2 while its internal metadata declares v0.4.0. The package remains `REVIEW_INCOMPLETE`; the discrepancy has not been repaired. Independent validation against governing STSF 7.8.31 remains outstanding.

## 06 / Stewardship

First-party material is available under the [MIT License](LICENSE.md), including commercial use.

[Licensing scope](COMMERCIAL-LICENSING.md) / [Contributions](CONTRIBUTING.md) / [Security](SECURITY.md)

This README, repository-maintenance files under `.github/`, `.gitignore`, `.gitattributes` and repository policy documents are stewardship surfaces only. They do not define, replace, extend or override STSF authority. The verified source package establishes authoritative content through its STD, PRG, SPL, source-system binding, manifests and operator surfaces. Package mutation remains an external standalone DVA operation.

<details>
<summary>Source archive import gate</summary>

1. Verify the archive against its supplied SHA-256 sidecar.
2. Inspect archive paths before extraction.
3. Reject unsafe path traversal or special-file entries.
4. Preserve source bytes and filenames during intake.
5. Validate source-system bindings and required authority containers.
6. Record the imported package version and digest.
7. Run repository checks before treating the import as accepted.

</details>
