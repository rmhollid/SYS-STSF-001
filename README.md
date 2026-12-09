# SYS-STSF-001

Official repository for the STSF source system.

## Repository state

The STSF source package is [SYS-STSF-001 v7.8.42](SYS-STSF-001_v7.8.42/).
See the [operator guide](SYS-STSF-001_v7.8.42/read%20me.txt) for entry points and
the [release changelog](SYS-STSF-001_v7.8.42/CHANGELOG_v7.8.42.txt) for changes.

Archive SHA-256

`94c6842ca116b70f5c984877b0d4313c1f45761180abdbcf3a03ef8dbd917a2e`

## Access and licensing

STSF is intended to remain publicly accessible and useful for personal, educational, research, evaluation, and other noncommercial purposes.

**Commercial use is not granted by the public license. Commercial use requires a separate paid written license from the applicable STSF rights holder.**

See [LICENSE.md](LICENSE.md) and [COMMERCIAL-LICENSING.md](COMMERCIAL-LICENSING.md).

This repository is therefore source-available under a noncommercial-use model; the presence of public source does not imply unrestricted commercial-use rights.

## Authority boundary

Repository-maintenance files under `.github/`, along with `.gitignore`, `.gitattributes`, and repository policy documents are stewardship surfaces only. They do not define, replace, extend, or override STSF authority.

Authoritative source-system content is determined by the verified package itself, including its STD, PRG, SPL, source-system binding, manifests, and operator entry surfaces.

## Import gate

Before a source archive is accepted:

1. Verify the archive against its supplied SHA-256 sidecar.
2. Inspect archive paths before extraction.
3. Reject unsafe path traversal or special-file entries.
4. Preserve source bytes and filenames during intake.
5. Validate source-system bindings and required authority containers.
6. Record the imported package version and digest.
7. Run repository checks before treating the import as accepted.
