# Claude Code Instructions for io-xlogistx

## Project Overview

**io-xlogistx** is a multi-module Java Maven project providing security, networking, and HTTP utilities.

## Modules

| Module | Purpose |
|--------|---------|
| `core` | Core utilities, DNS client (dnsjava) |
| `common` | HTTP protocol handling, NIO networking, SMTP, DNS resolution |
| `http` | NIO HTTP/HTTPS server with WebSocket support |
| `shiro` | Apache Shiro security integration |
| `opsec` | PKI/X509 certificates, Bouncy Castle crypto, key management |
| `gui-audio` | Swing widgets, SVG icons, Markdown viewer, `MDToPDF` (Markdown → PDF via OpenHTMLtoPDF/PDFBox), `PDFViewerPanel` (PDFBox viewer: search, selection, save, print), `StatisticsPanel` (a read-only page of live figures from one `NVGenericMap`, 2026-12-05); see `gui-audio/CLAUDE.md` |
| `no-sneak` | **ACTIVE** - SSL/TLS & PQC security scanner, NMap network scanner |
| `apps` | Standalone apps: hex editor (`io.xlogistx.editor.hex`: `HexEditor` model, `HexPanel`, `HexEditorPane`, `HexEditorFrame`, `HexEditorConsole`) and PDF editor (`io.xlogistx.editor.pdf`: undoable page insert/delete/rotate/move, in-place rewriting of page text (same font, or another font / face / size / colour, underline / strikethrough / highlight), AcroForm filling, highlight/underline/strikeout, notes, ink, shapes, lines, text boxes with a chosen embedded font (bundled Roboto or any installed TrueType family, bold / italic / underline / strikethrough / text highlight / alignment), image stamps with quarter-turn rotation, annotation select/move/resize/restyle/delete, Help menu with the user guide `how-to.md` (F1) and version, cut / copy / paste / duplicate of annotations, a thumbnail sidebar with drag-reorder, files dropped on the window, remembered settings and recent files (`EditorSettings`), text boxes typed into on the page (`InPlaceTextEditor`), saving that keeps the undo history, several documents in tabs with copy/paste between them (`PDFEditorTabs`, 2026-10-19), over `PDFViewerPanel` via `PDFEditModel` + `PDFEditorPane`/`PDFEditorTabs`/`PDFEditorFrame`, entry point `PDFMain` (`Main.VERSION`); design `gui-audio/PDF-EDIT-DESIGN.md`); depends on `gui-audio`; see `apps/CLAUDE.md` |
| `xlogistx-s2t` | Offline speech-to-text (2026-11-24): microphone or WAV audio to text through whisper.cpp, called with the JDK 25 FFM API. Entry point `SpeechToTextFactory`; session `SpeechToText` (start / stop / cancel), engine `Transcriber`, CLI `io.xlogistx.s2t.tools.S2TDemo`. Native library packaged for Windows x86-64 only; platform split in `io.xlogistx.s2t.platform`. Model file is supplied by the application, never packaged. Java 25; see `xlogistx-s2t/CLAUDE.md` and `xlogistx-s2t/native/README.md` |
| `xlogistx-mcp` | MCP server (2026-11-26) on the NIO HTTP server: endpoint bean `io.xlogistx.mcp.services.MCPEndpoint` maps `POST /mcp` (permission `mcp:access`, Origin allow-list). Transport-agnostic core `MCPServer` (one JSON-RPC message in, one reply out, stateless, so a WebSocket relay can reuse it); dual-era: modern 2026-07-28 (version in `_meta`, `MCP-Protocol-Version`/`Mcp-Method`/`Mcp-Name` headers validated, `server/discover`) and legacy 2025-03-26..2025-11-25 (`initialize`, `ping`, no session id). JSON only through `GSONUtil` with `printNull=true` (else `false`/`0` vanish). File tools in `io.xlogistx.mcp.fs` confined by `FileAccessPolicy` (real-path containment; walks check each directory's real path because Windows junctions report as plain directories): read `list_allowed_roots`, `get_file_info`, `read_file`, `list_directory`, `search_files`, `search_text`; write (off when `read-only`) `write_file`, `edit_file`, `create_directory`. Java 8 like `http`. Run config in `xlogistx-mcp/src/main/resources`, all loaded by `classpath:`: `mcp_server_config.json` (plain HTTP on port 5080, root `D:/dev/data/mcp-sandbox`), `mcp-shiro.ini`, `mcp-shiro-users.ini` (role `mcp = mcp:access`); start with `io.xlogistx.http.NIOHTTPServer mcp_server_config.json`. Tests (45, run with `-DskipTests=false`): `MCPServerTest`, `FileSystemToolsTest`, `MCPEndpointHTTPTest` (live server + Shiro) |

## Current Focus: no-sneak Module

Building an SSL/TLS security scanner with Post-Quantum Cryptography (PQC) support.

**Key Documents:**
- `no-sneak/README.md` - Full requirements specification
- `no-sneak/ACTION-PLAN.md` - Implementation plan and progress tracking

**To resume work:** Read `no-sneak/ACTION-PLAN.md` for current status and next steps.

## Build Commands

```bash
# Build entire project
mvn clean install

# Build specific module with dependencies
mvn clean install -pl no-sneak -am

# Run tests
mvn test

# Run specific test
mvn test -pl no-sneak -Dtest=PQCScannerTest
```

## Key Dependencies

- **Bouncy Castle** (bcprov-jdk18on, bcpkix-jdk18on, bc-tls 1.83) - PKI, crypto, PQC support
- **dnsjava** - DNS resolution
- **Apache SSHD** - SSH client
- **Jakarta Mail** - Email support

## Code Style

- Java package base: `io.xlogistx`
- Prefer NIO for network operations (existing infrastructure in `common/nio`)
- Follow existing patterns in the codebase
- Use kebab-case for JSON/API field names

## Architectural Rules (IMPORTANT)

1. **All utility functions MUST go in `opsec/src/main/java/io/xlogistx/opsec/OPSecUtil.java`**
   - Certificate utilities
   - TLS/SSL helpers
   - Cryptographic operations
   - PQC functions

2. **Use Bouncy Castle exclusively** for all cryptographic operations
   - No alternative crypto libraries (e.g., liboqs)
   - BC already supports ML-KEM, ML-DSA for PQC

3. **TLS Implementation: Bouncy Castle TLS API**
   - **BC TLS API** for PQC scanning: Full control over key exchange, cipher suites
   - `PQCTlsClient` advertises PQC hybrid algorithms
   - `PQCTlsClientProtocol` intercepts key_share for detection

4. **Async HTTP: Use `HTTPURLCallback` + `HTTPNIOSocket`**
   - For any async HTTP operations (CRL downloads, OCSP requests, etc.)
   - Do NOT create custom blocking HTTP clients
   - `HTTPNIOSocket` wraps `NIOSocket` for truly event-driven, multiplexed HTTP
   - `HTTPURLCallback` handles both HTTP and HTTPS URLs

5. **Pure NIO Callback Architecture (No CompletableFuture/ForkJoinPool)**
   - `PQCCallback` is the main entry point — orchestrates scanning via callbacks, not futures
   - Phase 1 (handshake) uses `PQCNIOScanner` which calls `ScanCallback.onHandshakeComplete()`
   - Phase 2 (revocation, ciphers, versions) uses child probes (`CipherProbeCallback`, `VersionProbeCallback`)
   - Completion tracked via `AtomicInteger pendingCount` — when all tasks decrement to 0, result is delivered
   - Zero blocking, zero waiting — entirely event-driven on NIO selector thread
   - Every probe/child task MUST resolve exactly once (success/fail/timeout) or `pendingCount` never reaches 0 and the scan hangs. `PQCScanCallback` arms a master watchdog as the last-resort safety net.

6. **Revocation policy (do NOT regress)**
   - Order: handshake-**stapled OCSP** (instant, zero network) → classify when no active OCSP possible → one short **soft-fail** active OCSP. **Never fetch CRLs**, **never block the scan**, never false `REVOKED`.
   - Status semantics (`OPSecUtil.RevocationStatus`) — keep these distinct, grading depends on it:
     - `NOT_SUPPORTED` (method `"NOT_SUPPORTED"`): cert has **no OCSP URL** and none stapled — CA design (e.g. Let's Encrypt short-lived/CRL model). **Normal/expected, NOT a failure** — must not be penalized.
     - `UNKNOWN` (method `"NOT_CHECKED"`/`"TIMEOUT"`): *should* be checkable but wasn't (issuer missing, timeout, responder said unknown).
     - `ERROR`: responder/HTTP/parse failure. `GOOD`/`REVOKED`: definitive.
   - Unknown/Not-supported revocation never forces `UNTRUSTED`; only a confirmed `REVOKED` does. Browser-style soft-fail.

7. **Certificate trust (do NOT regress)**
   - Chain validity = **PKIX path validation to a trusted Root CA** via `OPSecUtil.validateChain()` (JDK cacerts anchors), NOT signature-linkage. Trust store unavailable → `UNKNOWN` soft-fail, never throw/block.
   - A trust failure (leaf EXPIRED/NOT_YET_VALID, chain not trust-anchored, expired-in-chain, or confirmed revoked) MUST force `overall-status = UNTRUSTED` **regardless of PQC readiness** — trust outranks quantum-readiness.
   - Hostname mismatch (`OPSecUtil.matchesHostname`, RFC 6125) is **report-only** — recorded + recommended, never forces `UNTRUSTED` (supports IP/vhost scans).

## Important Files

### PQC Scanner (Active Development)
- `no-sneak/src/main/java/io/xlogistx/nosneak/scanners/PQCCallback.java` - **Main entry point** - Pure NIO callback orchestrator (replaces CompletableFuture)
- `no-sneak/src/main/java/io/xlogistx/nosneak/scanners/PQCNIOScanner.java` - Phase 1 TLS handshake scanner (used by PQCCallback)
- `no-sneak/src/main/java/io/xlogistx/nosneak/scanners/PQCScanResult.java` - Result container
- `no-sneak/src/main/java/io/xlogistx/nosneak/scanners/ScanCallback.java` - Interface between PQCNIOScanner and PQCCallback
- `no-sneak/src/main/java/io/xlogistx/nosneak/scanners/TLSProbeCallback.java` - Base class for NIO TLS probes
- `no-sneak/src/main/java/io/xlogistx/nosneak/scanners/CipherProbeCallback.java` - NIO cipher enumeration probe
- `no-sneak/src/main/java/io/xlogistx/nosneak/scanners/VersionProbeCallback.java` - NIO protocol version probe
- `no-sneak/src/main/java/io/xlogistx/nosneak/scanners/NIORevocationChecker.java` - Revocation: stapled OCSP (instant) → short-circuit `NOT_CHECKED` → 5s soft-fail active OCSP. **No CRL** (intentionally removed: huge/unreachable for Let's Encrypt; was the hang source). Never blocks the scan, never returns false `REVOKED`.
- `no-sneak/src/main/java/io/xlogistx/nosneak/scanners/PQCTlsClient.java` - BC TLS client with PQC + RFC 6066 OCSP stapling capture (`getStapledOCSPResponse()`)
- `no-sneak/src/main/java/io/xlogistx/nosneak/scanners/PQCTlsClientProtocol.java` - Key exchange interception
- `no-sneak/src/main/java/io/xlogistx/nosneak/scanners/PQCSSLStateMachine.java` - Handshake state machine
- `no-sneak/src/main/java/io/xlogistx/nosneak/services/QDZChecker.java` - REST endpoint (uses PQCCallback)

### Crypto & Certificates
- `opsec/src/main/java/io/xlogistx/opsec/OPSecUtil.java` - X509, PKI, PQC utilities; `validateChain()` (PKIX→cacerts trust anchoring) and `matchesHostname()` (RFC 6125) live here
- `opsec/src/main/java/io/xlogistx/opsec/CRLReader.java` - CRL checking
- `opsec/src/main/java/io/xlogistx/opsec/SecretStore.java` - one-password BCFKS vault (2026-09-16): text secrets (`db.url`, `db.user`, `db.password`, ...) read back as `NVGenericMap` for app config, AES master keys, ML-DSA / ML-KEM key pairs with certificates; CLI `store= store.password= command=create|put|get|list|remove|ml-dsa|ml-kem|secret-key`. BCFKS on purpose: with BC at provider position 1, both PKCS12 implementations refuse the PBE secret entries. Reserved text entry `super-admin-id` (username or email, validated/normalized by zoxweb `SecConst.SubjectIDFilter`): `setSuperAdminID`/`getSuperAdminID`/`removeSuperAdminID`, CLI `put|get|remove name=super-admin-id`. Enum `SecretStore.StoreParam` (2026-10-04, implements zoxweb `GetName` + `IsMandatory`) names the entries an application reads at start-up and says which a store must hold: `MASTER_KEY` (`master-key`), `SUPER_ADMIN_ID`, `SUPER_ADMIN_PASSWORD` (`super-admin-password`, the super admin's initial password), `DB_URL` (`db.url`) are mandatory; `DB_USER`, `DB_PASSWORD`, `DB_ENC_PASSWORD` (`db.enc-password`, H2 file password) are optional; `missingMandatory()` lists the mandatory entries a store lacks. Tests: `SecretStoreTest` (9).
- `SecretStore` hardening (2026-11-10): a new store is written with scrypt (`SecretStore.KDF.SCRYPT`, N=32768 r=8; BCFKS runs r as p too) instead of Bouncy Castle's default PBKDF2-HMAC-SHA512 at 51200 iterations; `KDF.PBKDF2` (300000 iterations) is the alternative (`create(file, password, kdf)`, CLI `command=create kdf=scrypt|pbkdf2`). The KDF is written in the file and kept by every later save. Stores made before this date open and save unchanged; `upgradeKDF(kdf)` + `save()` or CLI `command=upgrade [kdf=]` moves one over. `describeKDF(file)` reads a file's KDF without the password (CLI `list` prints it). A new store's password needs `MIN_PASSWORD_LENGTH` (8) characters; `open` never checks length. POSIX: a new store file is `rw-------`, an existing one keeps its permissions on save; Windows ACLs are left alone. Cost: about 1 s per key derivation on the dev machine, two per open and two per save. Tests: `SecretStoreTest` is now 13 (the POSIX one is skipped on Windows).

### Datastore-backed security (shiro module, package `io.xlogistx.shiro.ds`; moved here 2026-10-04)
Moved from `zoxweb-datastore/xlogistx-shiro-ds`, package name unchanged, because they depend only on
core interfaces (`APIDataStore`, `DomainSecurityManager`), Apache Shiro and this module. They must
stay Java 8 compatible like the rest of the module.
- `shiro/src/main/java/io/xlogistx/shiro/ds/ShiroDSDomainSecurityManager.java` - the `DomainSecurityManager` implementation on any `APIDataStore`: subjects, principals, credentials, catalog, grants, app model, registrar, logins (password, JWT signed by a signing key; `loginUnboundSubjectJWT` for `SubjectSwap`). Creating a subject requires a `KeyMaker` with the master key on the store configuration.
- `shiro/src/main/java/io/xlogistx/shiro/ds/DSAuthorizingRealm.java` - the Shiro realm; holds the core `DomainSecurityManager` interface; no-arg constructor for `shiro.ini`; the super-admin id is set at start-up from the SecretStore's `super-admin-id`, never hard coded. Implements core's `AuthorizationInfoLookup<PrincipalCollection, AuthorizationInfo>` (input type first since 2026-10-05), as does `XlogistXIniRealm`; `ShiroUtil.lookupAuthorizationInfo` casts a realm to it.
- `shiro/src/main/java/io/xlogistx/shiro/ds/GrantFlattener.java` - subject GUID to roles and permission strings, including the synthesized self permission.
- `shiro/src/main/java/io/xlogistx/shiro/ds/SecuritySetup.java` - catalog seeding, common app, super-admin bootstrap.
- `opsec/src/main/java/io/xlogistx/shiro/ds/tools/SecurityAdminTool.java` - the admin CLI (catalog seeding, super-admin bootstrap and password reset, subjects, role grants, apps, registrar keys). Moved here from `zoxweb-datastore/xlogistx-shiro-ds` on 2026-10-05, package name unchanged. It is in `opsec` and not in `shiro` because it needs `SecretStore`, and `opsec` depends on `shiro`. It imports no datastore implementation: it loads its datastore creator by class name (`ds.creator=`, default constant `io.xlogistx.datastore.h2p.H2PDSCreator`), so that class and its JDBC drivers must be on the runtime classpath; this repo does not depend on zoxweb-datastore. Java 8 like the rest of the module.
- Not here: every test of these classes is in zoxweb-datastore, because the tests need `H2PDataStore` and that repo already depends on this one. Since 2026-10-05 (module `xlogistx-shiro-ds` removed) they are in `zoxweb-datastore/h2p-datastore/src/test/java/io/xlogistx/shiro/ds/test/`, the test keystores in `zoxweb-datastore/h2p-datastore/src/test/resources/`, and the design notes and session logs in `zoxweb-datastore/h2p-datastore/SHIRO-DS.md`.

### Networking & DNS
- `common/src/main/java/io/xlogistx/common/dns/DNSRegistrar.java` - DNS resolution with caching

### NMap Scanner (Network Scanning)
- `no-sneak/src/main/java/io/xlogistx/nosneak/nmap/NMapScanner.java` - Main scan orchestrator
- `no-sneak/src/main/java/io/xlogistx/nosneak/nmap/scan/tcp/TCPConnectScanEngine.java` - TCP scanning
- `no-sneak/src/main/java/io/xlogistx/nosneak/nmap/discovery/HostDiscovery.java` - Host discovery
- `no-sneak/src/main/java/io/xlogistx/nosneak/nmap/service/ServiceDetector.java` - Service detection

### HTTP/TLS Server
- `http/src/main/java/io/xlogistx/http/NIOHTTPServer.java` - HTTPS server with SSLContext

### GUI (gui-audio)
- `gui-audio/src/main/java/io/xlogistx/gui/MDToPDF.java` - Markdown → PDF (commonmark → OpenHTMLtoPDF → PDFBox, embedded Roboto fonts, CLI `md=... pdf=... css=...`)
- `gui-audio/src/main/java/io/xlogistx/gui/pdf/PDFViewerPanel.java` - PDFBox Swing viewer (package `io.xlogistx.gui.pdf` since 2026-10-28, with `PDFViewerApp`, `PDFThumbnailPanel`, `PDFSecurity`, `PDFToolHandler`, `PDFToolContext`, `PDFToolHandlers`, `PageTransform`): lazy background rendering, LRU cache, zoom/fit, search highlighting, text selection/copy, clickable links (URI + in-document), open/save/print
- `gui-audio/src/main/java/io/xlogistx/gui/pdf/PDFViewerApp.java` - standalone PDF viewer app (main class) around `PDFViewerPanel`: `PDFViewerApp [file.pdf | file.md]`
- `gui-audio/src/main/java/io/xlogistx/gui/MDViewerPanel.java` - read-only Markdown viewer
- `gui-audio/src/main/java/io/xlogistx/gui/MermaidRenderer.java` - pure Java Mermaid flowchart → PNG (no JS/network); MDToPDF embeds ```mermaid blocks as images
- PDFBox version: `pdfbox.version` in the root pom (3.0.8) must match the line OpenHTMLtoPDF (`openhtmltopdf.version`, external parent pom) is built against
- Tests: `gui-audio/src/test/java/io/xlogistx/gui/MDToPDFTest.java`, `MermaidRendererTest.java`, `PDFViewerPanelTest.java` (headless-safe); demos `MDViewerDemo`, `PDFViewerDemo`

## PQC Scanner Quick Reference

### Detected PQC Algorithms
- **Key Exchange**: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024
- **Signatures**: ML-DSA (Dilithium), Falcon, SPHINCS+

### PQCScanResult Fields
- `host`, `port`, `scan-id`, `scan-time-in-ms`
- `success`, `secure` (TLS detected)
- `tls-version`, `tls-version-pqc-capable`
- `key-exchange-type` (PQC_HYBRID, ECDHE, DHE, RSA)
- `key-exchange-algorithm`, `key-exchange-pqc-ready`
- `cipher-suite`
- `cert-signature-type`, `cert-signature-algorithm`
- `cert-public-key-type`, `cert-public-key-size`, `cert-pqc-ready`
- `cert-not-before`, `cert-not-after`, `cert-time-valid`
- `cert-validity-state` (VALID | EXPIRED | NOT_YET_VALID), `cert-chain-time-valid`
- `cert-chain-valid` (PKIX-anchored to trusted Root CA), `cert-chain-trust` (TRUSTED/UNTRUSTED_ROOT/SELF_SIGNED/INCOMPLETE_CHAIN/EXPIRED_IN_CHAIN/INVALID_SIGNATURE/UNKNOWN), `cert-chain-trust-message`
- `cert-hostname-valid` (RFC 6125; **report-only**), `cert-hostname-message`
- `cert-subject`, `cert-issuer`
- `cert-chain[]` — per-cert breakdown: `index`, `subject`, `issuer`, `not-before`, `not-after`, `time-valid`, `validity-state`, `self-signed`, `is-ca`, `role` (leaf/intermediate/root). Servers don't send the Root CA; when the chain is `TRUSTED`, the PKIX-matched trusted root (from the cacerts trust store, via `OPSecUtil.ChainTrustResult.getTrustAnchor()`) is appended as the final `role:"root"` entry so the chain is complete (skipped if the server already sent a self-signed root)
- `trust-verdict` (TRUSTED | EXPIRED | NOT_YET_VALID | UNTRUSTED_CHAIN | CHAIN_TIME_INVALID | REVOKED | UNKNOWN) + `trust-reason` — concise backend-computed trust summary (set in `Builder.build()`, mirrors the `UNTRUSTED` conditions); the UI should consume this rather than re-deriving
- `overall-status` (READY, PARTIAL, NOT_READY, **UNTRUSTED**, ERROR) — a cert trust failure (expired/not-yet-valid leaf, chain not trust-anchored, expired-in-chain, or revoked) forces `UNTRUSTED` regardless of PQC readiness; hostname mismatch does **not**
- `recommendations`

### REST Endpoint
```
GET /check-qdz/{domain}/{detailed}
```

## Tests

Key test files:
- `no-sneak/src/test/java/io/xlogistx/nosneak/scanners/PQCCallbackTest.java` - Tests for PQCCallback (main entry point)
- `no-sneak/src/test/java/io/xlogistx/nosneak/scanners/PQCScannerTest.java` - Tests for handshake and helper methods
- `common/src/test/java/io/xlogistx/common/dns/DNSRegistrarTest.java`

## Notes

- Platform: Windows (Cygwin available)
- IDE: IntelliJ IDEA
- Ask before making commits
