# SYS-STSF-001

![STSF — Simplified Technical Standard Formatting](.github/branding/stsf-banner.svg)

STSF is a deterministic, self-hosting system for defining technical standards, binding program behavior to those standards, and validating documents and source systems against an exact governing version.

| Package | Governing standard | License |
| --- | --- | --- |
| [7.8.44](SYS-STSF-001_v7.8.44/) | [7.8.31 / REVIEW](SYS-STSF-001_v7.8.44/std/STD-STSF-001_v7.8.31_reconstructed_REVIEW.txt) | [MIT](LICENSE.md) |

[Technical guide for v7.8.43](docs/STSF-TECHNICAL-GUIDE_v0.1.3.md) / [Operator guide](SYS-STSF-001_v7.8.44/read%20me.txt) / [Changes](SYS-STSF-001_v7.8.44/CHANGELOG_v7.8.44.txt)

## 01 / System

![STD to PRG to SPL authority chain; CMP is governed execution](docs/diagrams/authority.svg)

STD → PRG → SPL is the authority chain. CMP operates beneath it and does not create independent authority.

| Surface | Function | Source |
| --- | --- | --- |
| STD | Requirements, interfaces and constraints | [std/](SYS-STSF-001_v7.8.44/std/) |
| PRG | Callable behavior and STD traceability | [prg/](SYS-STSF-001_v7.8.44/prg/) |
| SPL | Compiler, language semantics and reference runtime | [spl/](SYS-STSF-001_v7.8.44/spl/) |
| CMP | Context-minimized compute and payload integrity | [cmp/](SYS-STSF-001_v7.8.44/cmp/) |
| Validation | Document and source-system conformance | [stsf.py](SYS-STSF-001_v7.8.44/stsf.py) |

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
cd SYS-STSF-001/SYS-STSF-001_v7.8.44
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

[Operator reference](SYS-STSF-001_v7.8.44/read%20me.txt) / [SPL user guide](SYS-STSF-001_v7.8.44/spl/docs/SPL-USER-GUIDE-001_v0.1.1.txt) / [Examples](SYS-STSF-001_v7.8.44/spl/examples/)

## 04 / Machine-operable records

| Artifact | Content |
| --- | --- |
| [spec.ast.json](SYS-STSF-001_v7.8.44/artifacts/spec.ast.json) | Canonical specification |
| [requirements.index.json](SYS-STSF-001_v7.8.44/artifacts/requirements.index.json) | Requirements |
| [interfaces.index.json](SYS-STSF-001_v7.8.44/artifacts/interfaces.index.json) | Interfaces |
| [validation-rules.index.json](SYS-STSF-001_v7.8.44/artifacts/validation-rules.index.json) | Validation rules |
| [traceability.json](SYS-STSF-001_v7.8.44/artifacts/traceability.json) | Traceability |
| [artifact-manifest.json](SYS-STSF-001_v7.8.44/artifacts/artifact-manifest.json) | Artifact identity and integrity |

## 05 / Version and evidence

Package version and governing-standard version are distinct. Current conformance is exact-version only; legacy or archival documents are not current-version PASS.

| Record | Source |
| --- | --- |
| Package manifest | [MANIFEST.json](SYS-STSF-001_v7.8.44/MANIFEST.json) |
| File hashes | [MANIFEST.sha256](SYS-STSF-001_v7.8.44/MANIFEST.sha256) |
| Binding | [SOURCE_SYSTEM_BINDING.json](SYS-STSF-001_v7.8.44/SOURCE_SYSTEM_BINDING.json) |
| Build status | [VERIFICATION_EXTERNAL](SYS-STSF-001_v7.8.44/reports/current/STSF_7.8.44_BUILD_STATUS.json) |
| Historical evidence | [reports/history/](SYS-STSF-001_v7.8.44/reports/history/) |

The [sealed source archive](SYS-STSF-001_v7.8.44.tar.gz) and its [SHA-256 sidecar](SYS-STSF-001_v7.8.44.tar.gz.sha256) are available in this repository.

```text
36b3f800788558557099b219f9c06cfb5565667f058c69bd10d793b06415d345
```

The SPL parent standard’s filename and internal metadata both identify v0.4.2. The package remains `REVIEW_INCOMPLETE` pending independent conformance verification against governing STSF 7.8.31. [Repository integrity runs](https://github.com/rmhollid/SYS-STSF-001/actions/workflows/repository-integrity.yml) preserve native validation output.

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
