# STSF — Simplified Technical Standard Formatting

![STSF — Standards, software and conformance](.github/branding/stsf-banner.svg)

**Human-readable standards. Machine-operable specifications. Traceable program behavior.**

| Source package | Governing STSF version | License |
| :---: | :---: | :---: |
| [v7.8.42](SYS-STSF-001_v7.8.42/) | [v7.8.31 · REVIEW](SYS-STSF-001_v7.8.42/std/STD-STSF-001_v7.8.31_reconstructed_REVIEW.txt) | [MIT](LICENSE.md) |

[Technical guide](docs/STSF-TECHNICAL-GUIDE_v0.1.0.md) · [Architecture](#architecture) · [Getting started](#getting-started) · [SPL example](#a-small-spl-example) · [Generated artifacts](#machine-operable-artifacts) · [Version and integrity](#version-and-integrity)

---

## What is STSF?

STSF is a deterministic, self-hosting technical-standard format and source-system framework. It connects written technical specifications with machine-readable requirements, program contracts, language semantics and validation tooling.

A governed document follows a prescribed fifteen-section structure. The system parses its intrinsic content, produces a canonical JSON abstract syntax tree (AST), calculates its SHA-256 identity and evaluates conformance against the exact governing version.

The objective is to make technical specifications understandable to people and usable by software while keeping governing authority explicit.

### What it provides

| Capability | Purpose |
| --- | --- |
| Structured standards | Define scope, requirements, interfaces, constraints and validation criteria. |
| Canonical documents | Produce a deterministic representation of intrinsic document content. |
| Exact-version validation | Identify structural and semantic defects against the governing version. |
| Program contracts | Bind callable behavior, inputs, outputs, side effects and failures to standards. |
| Language tooling | Compile SPL, emit canonical intermediate representation and evaluate it in a reference runtime. |
| Governed computation | Exchange context-minimized payloads through the CMP interface with integrity checking. |
| Traceability | Produce machine-operable indexes for requirements, interfaces, validation rules and their links. |

## Architecture

For an illustrated walkthrough of document processing, SPL compilation, CMP and validation, see the [technical guide](docs/STSF-TECHNICAL-GUIDE_v0.1.0.md).

```mermaid
flowchart TD
    STD["STD — Governing standards"] --> PRG["PRG — Program and function contracts"]
    PRG --> SPL["SPL — Language and runtime binding"]
    SPL -.-> CMP["CMP — Governed compute execution"]
```

The authority chain is **STD → PRG → SPL**. CMP is a governed execution surface beneath the chain, not an independent authority source. This diagram is explanatory, not normative.

| Layer | Responsibility | Explore |
| --- | --- | --- |
| **STD** | Governing requirements, rules and constraints | [Standards](SYS-STSF-001_v7.8.42/std/) |
| **PRG** | Explicit mapping from STD authority to callable behavior | [Program artifacts](SYS-STSF-001_v7.8.42/prg/) |
| **SPL** | Language semantics, compiler, runtime and executable expression | [Language materials](SYS-STSF-001_v7.8.42/spl/) |
| **CMP** | Governed compute boundary and program/host adapters | [Compute materials](SYS-STSF-001_v7.8.42/cmp/) |
| **STSF validation** | Document and source-system validation | [Entry point](SYS-STSF-001_v7.8.42/stsf.py) · [Validation resources](SYS-STSF-001_v7.8.42/validation/) |

CMP exposes a single public operation, `cmp(job_id, payload, sha256)`, returning the same three-field record shape with the result payload and its digest. The host adapter receives only payload bytes; context minimization is not a guarantee of cryptographic secrecy.

## Getting started

Use a compatible Unix-like environment with Git and Python 3. Clone the repository and enter the versioned package:

```sh
git clone https://github.com/rmhollid/SYS-STSF-001.git
cd SYS-STSF-001/SYS-STSF-001_v7.8.42
./stsf.py validate
./stsf.py self-test
```

The executable entry point uses an isolated Python launcher. Do not invoke it with ordinary `python3 stsf.py`.

To inspect a governed document, substitute its path for `FILE`:

```sh
./stsf.py validate-document FILE --mode summary
./stsf.py canonical FILE --mode audit
```

See the [operator guide](SYS-STSF-001_v7.8.42/read%20me.txt) for the full supported entry points and constraints.

### A small SPL example

The following is the package's existing [hello.spl](SYS-STSF-001_v7.8.42/spl/examples/hello.spl) example. It imports explicit functions, clamps an integer to a bounded range, prints it and returns the result.

```text
module examples.hello;
import spl.core.math { clamp };
import spl.core.io { print_int };
export { main };

effect fn main(value: Int) -> Int {
    let limited: Int = clamp(value, 0, 10);
    print_int(limited);
    return limited;
}
```

Explore the [SPL user guide](SYS-STSF-001_v7.8.42/spl/docs/SPL-USER-GUIDE-001_v0.1.1.txt), [compiler and runtime guide](SYS-STSF-001_v7.8.42/spl/docs/SPL-COMPILER-RUNTIME-GUIDE-001_v0.1.1.txt), [language references](SYS-STSF-001_v7.8.42/spl/reference/) and [examples](SYS-STSF-001_v7.8.42/spl/examples/).

## Machine-operable artifacts

The source package includes six generated integral artifacts:

| Artifact | Contents |
| --- | --- |
| [Canonical AST](SYS-STSF-001_v7.8.42/artifacts/spec.ast.json) | Structured specification representation |
| [Requirements index](SYS-STSF-001_v7.8.42/artifacts/requirements.index.json) | Requirements records |
| [Interfaces index](SYS-STSF-001_v7.8.42/artifacts/interfaces.index.json) | Interface records |
| [Validation rules index](SYS-STSF-001_v7.8.42/artifacts/validation-rules.index.json) | Validation rule records |
| [Traceability](SYS-STSF-001_v7.8.42/artifacts/traceability.json) | Traceability records |
| [Artifact manifest](SYS-STSF-001_v7.8.42/artifacts/artifact-manifest.json) | Generated artifact inventory and integrity metadata |

## Version and integrity

The source package version and governing standard version are distinct. Current conformance is exact-version only; legacy or archival documents are not current-version PASS.

- **Source package:** [SYS-STSF-001 v7.8.42](SYS-STSF-001_v7.8.42/)
- **Governing standard:** [STD-STSF-001 v7.8.31 (REVIEW)](SYS-STSF-001_v7.8.42/std/STD-STSF-001_v7.8.31_reconstructed_REVIEW.txt)
- **Changes:** [Current changelog](SYS-STSF-001_v7.8.42/CHANGELOG_v7.8.42.txt)
- **Package records:** [Manifest](SYS-STSF-001_v7.8.42/MANIFEST.json) · [Manifest hashes](SYS-STSF-001_v7.8.42/MANIFEST.sha256) · [Source-system binding](SYS-STSF-001_v7.8.42/SOURCE_SYSTEM_BINDING.json)
- **Evidence:** [Current build-status record](SYS-STSF-001_v7.8.42/reports/current/STSF_7.8.42_BUILD_STATUS.json) · [Historical reports](SYS-STSF-001_v7.8.42/reports/history/)

Recorded source archive SHA-256 (not a digest of GitHub's autogenerated ZIP or tarball):

```text
94c6842ca116b70f5c984877b0d4313c1f45761180abdbcf3a03ef8dbd917a2e
```

Native validation outputs are external evidence bound to the sealed package SHA-256. This README does not certify conformance.

## Contributing and licensing

First-party STSF material is available under the [MIT License](LICENSE.md), including commercial use. See [licensing scope and prior releases](COMMERCIAL-LICENSING.md), [contribution guidance](CONTRIBUTING.md) and [security policy](SECURITY.md).

## Authority boundary

This README, repository-maintenance files under `.github/`, `.gitignore`, `.gitattributes` and repository policy documents are stewardship surfaces only. They do not define, replace, extend or override STSF authority.

Authoritative source-system content is determined by the verified package itself, including its STD, PRG, SPL, source-system binding, manifests and operator entry surfaces. CMP does not establish independent authority. Package mutation remains an external standalone DVA operation.

<details>
<summary>Source archive import gate</summary>

Before a source archive is accepted:

1. Verify the archive against its supplied SHA-256 sidecar.
2. Inspect archive paths before extraction.
3. Reject unsafe path traversal or special-file entries.
4. Preserve source bytes and filenames during intake.
5. Validate source-system bindings and required authority containers.
6. Record the imported package version and digest.
7. Run repository checks before treating the import as accepted.

</details>
