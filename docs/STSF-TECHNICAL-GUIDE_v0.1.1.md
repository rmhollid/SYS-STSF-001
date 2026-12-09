# STSF / Technical guide

[Return to project overview](../README.md) · [Operator guide](../SYS-STSF-001_v7.8.42/read%20me.txt)

**Guide revision 0.1.1** · Source package 7.8.42 · Governing STSF version 7.8.31 (REVIEW)

This is an explanatory repository guide, not a governing standard, execution authority or validation certificate.

## 1. From a written standard to machine-operable data

STSF defines a fixed document structure and a deterministic interpretation of that structure. A governed document contains fifteen top-level sections in a prescribed order. Its metadata and intrinsic machine-operable records are extracted under closed schemas.

```text
DOCUMENT BYTES
  |
  v
STRICT UTF-8 / NORMALIZATION / RECORD EXTRACTION
  |
  +-- Structural rejection --> DEFECTS / NO CANONICAL HASH
  |
  +-- Structural acceptance --> CANONICAL AST
                                 |        |
                                 |        +--> Declared artifacts
                                 |             (separate operation)
                                 v
                             CANONICAL JSON --> SHA-256
  |
  +-- Structural and semantic evaluation --> VALIDATION RESULT
```

This conceptual diagram separates intrinsic identity, evaluation and artifact generation; it is not a replacement for the normative operation order in Section 8.

| Concept | What it means |
| --- | --- |
| Intrinsic content | Emitted metadata, normalized sections and intrinsic records |
| Canonical AST | Deterministic JSON representation of accepted intrinsic content |
| Canonical hash | SHA-256 of canonical JSON bytes, not simply the raw file hash |
| Evaluation context | Target version and archival mode; excluded from intrinsic identity |
| Defects | Deterministic findings with locations, rules and severity |
| Current-state artifacts | Separately generated, declared machine-operable outputs subordinate to source authority |

Start with [the governing standard](../SYS-STSF-001_v7.8.42/std/STD-STSF-001_v7.8.31_reconstructed_REVIEW.txt), particularly Sections 5–8 and 13, and [the native implementation](../SYS-STSF-001_v7.8.42/stsf.py).

## 2. From authority to executable behavior

```text
STD  Governing authority
 |
 v
PRG  Callable behavior and contracts --> Exact STD references
 |
 v
SPL  Language and runtime binding
 :
 v
CMP  Governed execution; no independent authority
```

STD supplies governing authority. PRG identifies permitted callable behavior, its inputs, outputs, failure states and side effects. SPL supplies the language and runtime binding. CMP provides computation underneath that chain and does not establish independent authority.

The source-system binding descriptor supplies routing, not execution authority. Generated files and repository documentation do not establish new authority.

Read the [PRG parent standard](../SYS-STSF-001_v7.8.42/std/STD-PRG-001_v0.3.2.txt), [SPL parent standard](../SYS-STSF-001_v7.8.42/std/STD-SPL-001_v0.4.2.txt), [CMP parent standard](../SYS-STSF-001_v7.8.42/std/STD-CMP-001_v1.1.1.txt) and [binding descriptor](../SYS-STSF-001_v7.8.42/SOURCE_SYSTEM_BINDING.json).

## 3. SPL compilation and execution

The SPL subsystem has a package-local Python stage-0 implementation. Its language semantics come from the governing SPL material, not from unrestricted Python behavior.

```text
SPL SOURCE
  |
  v
LEXER --> PARSER --> SEMANTIC CHECKS --> CANONICAL IR
                                            |
                                            v
                                      REFERENCE RUNTIME
                                      ^             ^
                                      |             |
                                MODULE STATE    HOST REGISTRY
                                            |
                                            v
                          RESULT / FINAL STATE / OUTPUT
```

Compilation does not execute source or invoke host functions. The runtime resolves only the governed common-function imports and explicitly registered external verified functions; it does not invent missing host bindings.

| Component | Implementation |
| --- | --- |
| Lexical analysis | [lexer.py](../SYS-STSF-001_v7.8.42/prg/spl_core/lexer.py) |
| Parsing | [parser.py](../SYS-STSF-001_v7.8.42/prg/spl_core/parser.py) |
| Semantic checking | [semantic.py](../SYS-STSF-001_v7.8.42/prg/spl_core/semantic.py) |
| IR emission | [compiler.py](../SYS-STSF-001_v7.8.42/prg/spl_core/compiler.py) |
| Common functions | [stdlib.py](../SYS-STSF-001_v7.8.42/prg/spl_core/stdlib.py) |
| Reference runtime | [runtime.py](../SYS-STSF-001_v7.8.42/prg/spl_core/runtime.py) |

### Reproduce the supplied example

From the versioned package directory in a compatible Unix-like environment:

```sh
./spl.py check spl/examples/hello.spl
./spl.py compile spl/examples/hello.spl --output /tmp/hello.spl.ir.json
./spl.py run spl/examples/hello.spl --entry main --args '[15]'
./spl.py run-ir /tmp/hello.spl.ir.json --entry main --args '[15]'
```

The supplied source clamps the input to 0–10, prints it and returns it. For input 15, the expected return is 10. The runtime emits a JSON result including captured output. These commands are reproduced from the package guide; this repository guide does not assert a new successful execution.

[Example source](../SYS-STSF-001_v7.8.42/spl/examples/hello.spl) · [SPL user guide](../SYS-STSF-001_v7.8.42/spl/docs/SPL-USER-GUIDE-001_v0.1.1.txt) · [Compiler/runtime guide](../SYS-STSF-001_v7.8.42/spl/docs/SPL-COMPILER-RUNTIME-GUIDE-001_v0.1.1.txt)

## 4. CMP computation boundary

```text
REQUESTING PROGRAM
  |
  v
PROGRAM ADAPTER / DECOMPOSE AND MINIMIZE
  |
  v
CMP REQUEST  [job_id, payload, sha256]
  |
  v
HOST ADAPTER <--> COMPUTE DEVICE
  |              (payload bytes only)
  v
CMP RESPONSE [job_id, result payload, sha256]
  |
  v
PROGRAM ADAPTER / RECONSTRUCT RESULT
  |
  v
REQUESTING PROGRAM
```

The job identifier correlates input and output. SHA-256 verifies payload identity. The program adapter retains the contextual knowledge needed to reconstruct the result. Host-side operations are private to the active adapter. The standard does not prescribe a universal instruction language, backend selection or scheduling policy. Context minimization is not cryptographic confidentiality.

See [CMP standard](../SYS-STSF-001_v7.8.42/std/STD-CMP-001_v1.1.1.txt) and [compute resources](../SYS-STSF-001_v7.8.42/cmp/).

## 5. Validation and evidence

STSF separates document validation from source-system validation and from repository-maintenance checks.

| Operation | Operator command |
| --- | --- |
| Package validation | `./stsf.py validate` |
| Package self-test | `./stsf.py self-test` |
| Document validation summary | `./stsf.py validate-document FILE --mode summary` |
| Canonicalization audit | `./stsf.py canonical FILE --mode audit` |
| Source-system validation | `./stsf.py validate-source-system` |
| SPL conformance self-test | `./spl.py self-test` |

Replace FILE with a document path. Execute these launchers directly, not through ordinary python3 invocation of stsf.py.

The governing standard distinguishes validity, compliance, exact-version status and archival status. Prior-version conformance does not establish current-version conformance.

Package v7.8.42's [build-status record](../SYS-STSF-001_v7.8.42/reports/current/STSF_7.8.42_BUILD_STATUS.json) states VERIFICATION_EXTERNAL and records PENDING_SEALED_CANDIDATE_TESTS at construction. This guide does not infer that external verification passed or failed. Consult evidence bound to the sealed package digest.

The [repository integrity workflow](../.github/workflows/repository-integrity.yml) is a separate stewardship check and does not substitute for native package validation.

## 6. Where to read next

| Goal | Starting point |
| --- | --- |
| Understand governing requirements | [STD](../SYS-STSF-001_v7.8.42/std/) |
| Inspect callable implementation | [PRG](../SYS-STSF-001_v7.8.42/prg/) |
| Learn the language | [SPL references](../SYS-STSF-001_v7.8.42/spl/reference/) |
| Explore compute execution | [CMP](../SYS-STSF-001_v7.8.42/cmp/) |
| Read generated machine-operable data | [Artifacts](../SYS-STSF-001_v7.8.42/artifacts/) |
| Review source identity | [Manifest](../SYS-STSF-001_v7.8.42/MANIFEST.json) and [hashes](../SYS-STSF-001_v7.8.42/MANIFEST.sha256) |
| Find validation resources | [Validation](../SYS-STSF-001_v7.8.42/validation/) |

The diagrams use text-only, rectilinear information structure as a manual adaptation of the owner's STD-AESTHETIC-001 v2.0.0 design principles. No aesthetic compliance certification is claimed. All diagrams and explanatory text in this guide are non-normative. Package changes remain governed by the applicable external DVA operation; this guide lives outside the sealed source package.
