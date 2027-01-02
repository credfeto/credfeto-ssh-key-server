# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

<!--
Please ADD ALL Changes to the UNRELEASED SECTION and not a specific release
-->

## [Unreleased]
### Security
- Docker - move the runtime image to distroless cc-debian13 pinned by digest - #69
- Removed private key (server.pfx) from repository - cert path and passphrase are now configurable
- Challenge token signatures are now only accepted in canonical unpadded base64url form
### Added
- SSH key server with file system storage for per-host/user authorized public key management
- Signed challenge-response verification required for adding and deleting SSH keys
- Restriction to ed25519 and sk-ssh-ed25519 key types only
- Script (tools/generate-dev-cert.sh) to generate and trust a self-signed localhost TLS certificate
- Unhandled exceptions are now caught, logged with method/path, and returned as a JSON error body
- Admin CLI subcommands (add, delete, list) to manage authorised SSH keys on Credfeto.Keys.Server #50
- Tests pinning exact-match host lookup, and README steps for renaming a host (#60)
- Accept and verify ssh-mldsa44-ed25519 and ECDSA P-384/P-521 keys, with a key type allow-list - #72
- Accept and verify ssh-mldsa87-p384 (OpenSSH 10.7 ML-DSA-87/P-384 hybrid) keys - #72
### Fixed
- Logging:LogLevel default and category overrides now apply, so /ping no longer logs requests (#63)
- Corrected broken anchor in github-workflows.instructions.md (#visual-indicators -> #output-helpers)
- open_port_for_private_networks example no longer runs firewall-cmd --reload; callers reload instead
- Fix data loss in FileSystemKeyDataStore when the key file is corrupt or unreadable (#16)
- Reject malformed base64 SSH key data with 400 Bad Request instead of an unhandled 500 error (#17)
- Avoid eagerly allocating a SemaphoreSlim per AddKey/RemoveKey call in FileSystemKeyDataStore (#19)
- Challenge:HmacSecret is now validated at startup (non-empty, valid base64) instead of empty 500s
- Challenge and key responses now serialize as camelCase JSON, matching the documented API contract
- Challenge:HmacSecret and Keys:BasePath are now settable so the AOT config binder can assign them
- SSH signature verification incorrectly rejected every valid public key due to a wire-format bug
- Ed25519 SSH signature verification now correctly implemented using BouncyCastle.Cryptography (#32)
- Package references fixed for FunFair.BuildCheck after SDK 10.0.401; tests use xunit.v3.aot.mtp-v2
- Challenge ValidUntil for add/delete now uses Challenge:TtlSeconds instead of a hardcoded 300s (#18)
- Admin list prints full public key lines (--fingerprints for fingerprints); no Listening lines - #71
### Changed
- die() must output to stderr so error messages are not swallowed by stdout pipelines
- Corrected docs/api.md to describe the challenge-response authentication flow
- Migrated to .NET 11 (net11.0) with distroless runtime-deps:11.0-azurelinux3.0 image pinned by digest
- Endpoint loggers are now created once at startup and injected as keyed singletons
- Updated to .NET 11 rc.3 SDK and enabled runtime-async
- Docker runtime image moved to resolute chiseled-extra; docker build runs a --self-test (#48)
- Build - Keys.Server targets linux-x64 only so restore skips other platforms' runtime packs (#61)
- SDK - Updated DotNet SDK to 11.0.101
### Deprecated
### Removed
### Deployment Changes

<!--
Releases that have at least been deployed to staging, BUT NOT necessarily released to live.  Changes should be moved from [Unreleased] into here as they are merged into the appropriate release branch
-->

## [0.0.0] - Project created