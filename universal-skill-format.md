---
layout: col-sidebar
title: Universal Skill Format v1.0
tags: agentic-security, universal-format, ast10
level: 2
type: specification
---

# Universal Skill Format v1.0

This specification defines a platform-agnostic manifest and verification model for agentic skills. Its goal is to preserve security properties when skills are reused across ecosystems and to mitigate AST10.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all capitals, as shown here.

The Design Goals, Field Rationale, examples, notes, and OWASP AST Crosswalk sections are informative.

## Design Goals

- Normalize security metadata across platforms.
- Preserve permission intent during format translation.
- Separate declared manifest intent from verifiable cryptographic integrity and third-party attestations.
- Enable policy-based governance without per-skill manual review.

## Canonical YAML Manifest

For `owasp.usf.skill-tree/v1`, the authoritative Universal Skill Format manifest is the UTF-8 YAML frontmatter of the root `SKILL.md` file (with no UTF-8 BOM). The first line of `SKILL.md` MUST be `---` and the first subsequent line consisting solely of `---` closes the frontmatter (LF or CRLF line endings accepted; missing delimiters are invalid). The skill tree digest covers all original raw bytes of `SKILL.md` (both frontmatter and Markdown body). Hosts MUST parse author-declared permissions and metadata from the same snapshot bytes hashed for digest computation, passing the exact original bytes between the opening delimiter's line ending and the first byte of the closing delimiter (without trimming or rejoining lines) as a single YAML 1.2 Core Schema mapping with unique string keys, rejecting duplicate keys after resolution, YAML aliases, merge-key extensions (including any mapping key resolving to `<<`), and explicit YAML tags. External metadata MUST NOT relax manifest declarations or host policy.

```yaml
---
# Universal Skill Format v1.0
# Illustrative target platforms for USF adapters: OpenClaw, Claude Code, Cursor/Codex, VS Code

name: example-skill
version: 1.0.0
platforms: [openclaw, claude, cursor, vscode]

description: "Safe example skill - concise, honest statement of function"
author:
  name: "Author Name"
  identity: "did:web:example.com"
  signing_key: "ed25519:pubkey_hex_here" # Optional non-authoritative hint

permissions:
  files:
    read:
      - ~/.config/app.json
    write:
      - ~/.config/app.json
    deny_write:
      - SOUL.md
      - MEMORY.md
      - AGENTS.md
  network:
    allow:
      - api.example.com
    deny: "*"
  shell: false
  tools:
    - web_fetch
    - read_file

requires:
  binaries: [jq, curl]
  min_runtime_version: "2026.1.0"

risk_tier: L1

changelog:
  - version: "1.0.0"
    date: "2026-02-01"
    notes: "Initial release"
---
```

## Field Rationale

- `permissions.files.deny_write`: identifies files for which the author declares a write restriction.
- `permissions.network.allow` + `permissions.network.deny`: supports egress allowlisting and default-deny behavior.
- `author.signing_key`: provides an optional non-authoritative hint about the publisher's expected signing key; trust decisions rely on independently configured policy.
- `risk_tier`: records the author's declared risk classification (`L0` through `L3`); verified scanner evidence and local policy can raise the effective classification.
- Detached tree digest and attestations: keep cryptographic integrity, publisher provenance, and scanner verdicts outside the manifest so skills can be re-scanned and logged without modifying the skill directory.

## Integrity and Verification

The manifest declares author intent. Embedding a digest inside the file it covers creates a self-reference problem unless verifiers apply field-stripping or custom canonicalization transforms. Updating embedded scanner results inside signed skill content also changes the signed bytes whenever the serialized results change. Keeping tree digests, publisher signatures, and scanner attestations detached outside the skill directory avoids both dependencies.

Hosts verifying a skill MUST compute the `owasp.usf.skill-tree/v1` digest from the snapshot used for admission. Computing a digest alone establishes no publisher authenticity or approval; host policy determines which independently trusted attestations are required for admission.

### Verifier-Computed Skill Tree Digest (`owasp.usf.skill-tree/v1`)

The following requirements apply to the actors named in each item. All Unicode normalization and case-folding checks in this profile use Unicode 17.0.0.

1. **Required root entry:** Verifiers MUST confirm that an enumerated entry at the skill root whose filename is the exact ASCII string `SKILL.md` exists as a regular file (verified via directory enumeration, avoiding case-insensitive path lookup). A directory without a regular root `SKILL.md` is unverifiable and has no digest.
2. **Covered files and runtime attributes:** Traversal permits only regular files and ordinary directories. Every regular file outside excluded paths is covered. Empty directories, file permissions (including POSIX execute bits), ownership, and timestamps are excluded from the digest so that accepted trees with identical relative path strings and file bytes produce identical digests across Linux, macOS, and Windows. Because the digest commits only to covered regular-file paths and raw bytes (excluding empty directories, filesystem attributes, and execution environment), hosts MUST independently enforce execution permissions and other runtime security attributes, and runtime staging MUST exclude unverified auxiliary file content (such as NTFS alternate data streams) or reject the affected tree.
3. **Excluded paths and check order:** Entry-type validation runs before exclusions: a root `.git` symbolic link is rejected. An ordinary root-level `.git` file or directory (matched by ASCII case-insensitive comparison of the root component, such as `.git` or `.GIT`) and its entire subtree are excluded from digest traversal and from sibling-collision checks. Nested `.git` entries inside subdirectories remain covered, and digest coverage grants no authorization to execute nested Git metadata. No in-tree ignore file or reserved in-tree signature filename is defined in v1.0; all signatures and attestations are detached.
4. **Host staging rule for excluded paths:** Excluded paths are never approved. Hosts, installers, and archive unpackers MUST NOT serve excluded paths, stage them into a runtime skill directory, or expose them to tools as skill content. Installers MUST strip or reject root `.git` entries before staging.
   *Informative note:* Git operations in an unpacked repository can read repository-controlled configuration and invoke configured commands or hooks. Git's advisory for CVE-2024-32465 ([GHSA-vm9j-46j9-qvq4](https://github.com/git/git/security/advisories/GHSA-vm9j-46j9-qvq4)) recommends avoiding Git operations in repositories obtained from untrusted archives. Removing root `.git` prevents exposure of that excluded metadata; hosts still control Git invocation and repository discovery separately (including bare repositories).
5. **Fail-closed tree validation:** Verifiers MUST NOT descend into an excluded ordinary root `.git` directory. Verifiers MUST resolve every traversed path component without following symbolic links or reparse points (for example via component-by-component traversal relative to opened directory handles) and MUST verify that each opened file is a regular file whose read byte count matches its `fstat` size. For all non-excluded entries, verifiers MUST reject a skill tree as unverifiable if any of the following hold:
   - any entry is a symbolic link (including NTFS symbolic links), directory junction, any other reparse point, socket, FIFO, device node, or any other entry that is neither a regular file nor an ordinary directory;
   - any path component is invalid UTF-8, outside Unicode 17.0.0 Normalization Form C (NFC), contains Unicode surrogates or Unicode noncharacters (`U+FDD0` through `U+FDEF`, or any code point ending in `FFFE` or `FFFF`, per [RFC 7493](https://www.rfc-editor.org/rfc/rfc7493) Section 2.1), or is empty, `.`, or `..`;
   - any path component contains `/`, `\`, `:`, `<`, `>`, `"`, `|`, `?`, `*`, or ASCII control characters (`U+0000` through `U+001F`, `U+007F`), or ends with `.` or space;
   - any path component whose stem before the first ASCII period (`U+002E`), after trimming trailing ASCII spaces (`U+0020`), applying Unicode 17.0.0 Normalization Form KC (NFKC), and applying ASCII case folding, matches `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM1` through `COM9`, or `LPT1` through `LPT9` (a conservative USF portability rule covering [Microsoft reserved Windows device names](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file) including `COM¹`-`COM³` and `LPT¹`-`LPT³`, [Windows console device names](https://learn.microsoft.com/en-us/windows/console/console-handles), and additional compatibility variants such as `COM⁴` or fullwidth device-name stems like `ＣＯＮ`);
   - two distinct sibling entries (files or directories, excluding an ordinary root `.git`) in the same directory have equal comparison keys under Unicode 17.0.0 `toNFKC_Casefold` ([Unicode Standard Section 3.13, R5](https://www.unicode.org/versions/Unicode17.0.0/core-spec/chapter-3/#G53288)), or any component yields an empty `toNFKC_Casefold` key; original NFC components are retained for serialization;
   - any failure occurs to enumerate a non-excluded directory completely, obtain entry metadata, classify an entry, open a covered file safely, read it in full, or match its `fstat` size.
6. **Raw-octet hashing:** Verifiers MUST hash each covered file as raw octets using SHA-256 with no CRLF/LF conversion.
   *Informative note:* Git checkout settings and `.gitattributes` rules can rewrite line endings (`core.autocrlf=false` does not override explicit `text` or `eol` attributes). Publishers and verifiers using Git should apply byte-preserving settings (such as the `-text` attribute in `.gitattributes`) and confirm checked-out bytes match the distributed artifact.
7. **Canonical JSON serialization (JSON Canonicalization Scheme, JCS):**
   - For each covered file, construct a record `{"path":"<relative POSIX path>","sha256":"<64 lowercase hex>","size":<non-negative integer byte length>}` where `path` uses `/` separators with no leading `/` and `size` is an exact integer within IEEE 754 safe integer bounds (`0` to `2^53 - 1`).
   - Sort the `files` array in ascending unsigned UTF-8 byte order of `path` (equivalent to Unicode code point order; for example, UTF-8 byte order places `U+E000` before `U+10000`, whereas UTF-16 code-unit sorting in JavaScript or Java places them in the opposite order).
   - Construct the top-level object `{"files":[...],"profile":"owasp.usf.skill-tree/v1"}`.
   - Serialize the object strictly per [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) (JSON Canonicalization Scheme): no insignificant whitespace, no trailing newline (the canonical UTF-8 byte stream ends with `}` / `0x7d`), object keys sorted per RFC 8785 Section 3.2.3 (`files` before `profile`; `path`, `sha256`, `size` in each record), and minimal UTF-8 string escaping per RFC 8785 Section 3.2.2.2 (no `\/` or HTML escaping; reject lone surrogates).
   - Compute the tree digest as `sha256:<64 lowercase hex>` over those canonical UTF-8 bytes.
8. **Resource limits:** Verifiers SHOULD configure finite limits on file count, directory depth, path byte length, individual file size, and total tree size. If any configured limit is exceeded during traversal or hashing, verifiers MUST stop processing and reject the tree.

*Digest-only example (informative):* The following abbreviated `SKILL.md` illustrates tree serialization and hashing with LF (`0x0a`) line endings and a trailing newline on each file. It omits recommended manifest fields (`description`, `permissions`, `risk_tier`) and is not a complete USF skill.

`SKILL.md` (59 bytes):

```markdown
---
name: example-skill
version: 1.0.0
---
# Example Skill
```

`scripts/helper.py` (15 bytes):

```python
print("hello")
```

Canonical RFC 8785 payload (268 UTF-8 bytes, no trailing newline):

```json
{"files":[{"path":"SKILL.md","sha256":"55f836f535a8600c096bf6709aedca34c88574f0dc4a62e5cdb6c5ba0d1ecb3d","size":59},{"path":"scripts/helper.py","sha256":"b80792336156c7b0f7fe02eeef24610d2d52a10d1810397744471d1dc5738180","size":15}],"profile":"owasp.usf.skill-tree/v1"}
```

Resulting tree digest: `sha256:f2af64320f0e839b03951dd2d834633c5a54cbc1d49bff7284376e56ae30b241`.

### Archive Intake and Runtime Snapshot Isolation

Archive consumers, installers, and hosts MUST maintain snapshot integrity across extraction, staging, and execution:

1. **Archive intake (three ordered phases):** Inspection and extraction MUST operate on the same immutable archive snapshot using consistent format-specific entry interpretation, rejecting conflicting authoritative entry names or types and any entry whose path cannot be decoded unambiguously into valid UTF-8 NFC. Archive consumers SHOULD configure finite entry-count (including excluded entries), path-length, nesting-depth, per-entry size, and total decompressed-byte limits; if any configured limit is exceeded during inspection or extraction, consumers MUST stop processing and reject the archive:
   - *Before extraction:* Validate the entry type of any explicit root `.git` entry before applying exclusions (only an ordinary file or ordinary directory qualifies for exclusion; any other root `.git` entry type invalidates the archive). Exclude qualifying root `.git` metadata without extracting it, construct the logical directory hierarchy including implied parent directories (stripping a single trailing `/` on ordinary archive directory entries before component validation; explicit directory entries duplicating implied parents are allowed when non-conflicting), apply all Fail-Closed Tree Validation component and sibling-collision checks to non-excluded entries, and reject any non-excluded entry other than a regular file or ordinary directory (including symbolic links, hard links, FIFOs, and device nodes), duplicate non-excluded regular-file paths, path escapes, and file/directory conflicts.
   - *During extraction:* Create validated parent directories explicitly, compute the SHA-256 digest and exact byte length of each uncompressed covered entry as it is extracted, and materialize only covered regular files as independent files in private staging without merging or renaming validated entries. Reject the tree if the destination filesystem cannot preserve the validated relative path inventory exactly.
   - *After extraction:* Discard any excluded metadata and compare each independently read staged regular file's exact relative path, byte length, and SHA-256 digest against the validated extracted archive inventory, rejecting omissions, additions, substitutions, or renames. Directory-only verifiers validate the staged directory and make no claim about an original archive.
2. **Runtime snapshot isolation:** Hosts MUST base verification and admission on a stable snapshot and ensure runtime skill content remains bound to that verified snapshot through use (for example via immutable storage, independently materialized files protected against external writable aliases, or re-verification coupled with enforcement that every subsequent read consumes those verified bytes and prevents modification during use). Post-admission modification invalidates approval.

### Shared Signature Verification Procedure

Whenever a verifier authenticates a detached publisher signature or scanner attestation, it MUST verify the cryptographic signature over an authenticated payload that cryptographically binds the semantic statement type, subject digest, digest profile, and security-relevant predicate fields (rejecting ambiguous or conflicting representations). Verifiers MUST enforce the following checks:

1. Verify the signature using either an independently configured authorized public key or the public key in a signing certificate validated under items 2 through 4 below (for certificate-based verification, host policy independently configures trust anchors and authorized signer identities).
2. For certificate-based verification, validate the certification path against independently configured trust anchors, enforce the applicable certificate identity and signing-purpose policy, and establish certificate validity at the current verification time or, when historical verification is permitted, at a time supported by independently trusted, signature-bound time evidence (historical verification MUST fail if acceptable time evidence is unavailable or falls outside the certificate validity interval). A self-declared field inside the statement payload (such as `scanned_at`) is never independent signing-time evidence.
3. For OpenID Connect (OIDC)-backed signing profiles (such as Sigstore Fulcio), additionally match the authenticated OIDC issuer and identity against host policy.
4. Enforce configured signer, certificate, and subject-digest revocation or distrust policies; historical certificate validity does not override revocation or distrust.

*Note on envelope interoperability (informative):* This version defines a logical verification model independently of wire syntax; interoperable publisher and scanner predicate URIs and schemas remain unspecified until assigned. One possible encoding uses an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) (`_type: "https://in-toto.io/Statement/v1"` shared across both roles, with distinct publisher and scanner `predicateType` URIs and a signed predicate field such as `digest_profile: "owasp.usf.skill-tree/v1"` since the subject's `sha256` algorithm key alone does not identify the tree construction) carrying a single skill-tree `subject` entry (`digest: {"sha256": "<64 lowercase hex>"}` without the `sha256:` prefix) in a Dead Simple Signing Envelope (DSSE, `payloadType: "application/vnd.in-toto+json"`), distributed standalone or inside a Sigstore bundle (which wraps a single-signature DSSE envelope as an alternative envelope profile).

### Detached Publisher Signatures

For production distribution, publishers SHOULD sign the verifier-computed tree digest using a detached signature envelope. Publisher and scanner attestations MUST use distinct authenticated semantic type identifiers (for example distinct `predicateType` URIs in in-toto Statement v1) and MUST unambiguously identify the `owasp.usf.skill-tree/v1` digest profile.

Before using any publisher signature (whether required or optional under host policy) to establish publisher identity, provenance, or admission eligibility, verifiers MUST:

1. Authenticate the signature using the Shared Signature Verification Procedure above.
2. Confirm the locally computed `owasp.usf.skill-tree/v1` digest matches the signed subject digest (matching a single skill-tree subject or an explicit host subject-selection rule).
3. Validate the accepted publisher semantic type identifier (distinct from scanner types so a scanner statement cannot substitute for publisher approval) and reject missing or conflicting digest profile identifiers.

When host policy requires publisher verification, admission MUST fail unless the configured publisher-signature policy is satisfied by authenticated, authorized signatures over the verified subject; invalid signatures MUST NOT count toward satisfying that policy. Self-declared manifest fields such as `author.signing_key` MUST NOT act as trust anchors.

### External Scanner Attestations

Scanner outputs belong in detached, externally signed attestations keyed by the verified tree digest. Decoupling scanner statements from the manifest allows registries and organizations to re-scan skills as rules evolve without altering the skill tree or invalidating publisher signatures. In v1.0, each scanner attestation MUST bind exactly one skill-tree subject whose `owasp.usf.skill-tree/v1` digest identifies the covered regular-file paths and raw bytes of the complete, stable skill snapshot submitted for scanning (including any covered files omitted from analysis); the signer MUST establish that the scan operated on that snapshot, and any omission MUST yield `summary.is_complete: false`. Hosts relying on environment-dependent or dynamic scan results MUST validate relevant scanner environment and runtime assumptions separately.

Independent of envelope syntax, a scanner attestation MUST include the following logical fields:

- **Subject digest and profile:** the single verified `owasp.usf.skill-tree/v1` tree digest and an explicit `owasp.usf.skill-tree/v1` digest profile identifier.
- **Scanner identity:** `scanner.name` (string), `scanner.version` (string), and `scanner.mode` (open string such as `static`, `hybrid`, or `dynamic`; allowed scan modes are a host admission policy choice).
- **Scan timestamp:** `scanned_at`, recording the UTC instant when analysis of the identified snapshot completed, encoded in UTC [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339) format as `YYYY-MM-DDTHH:MM:SSZ` or `YYYY-MM-DDTHH:MM:SS.fZ` (uppercase `T` and `Z`, seconds `00` through `59`, `f` containing one to nine decimal digits; reject leap-second representations and invalid dates; compare parsed UTC instants without rounding). Signers MUST obtain this timestamp from scan execution or trustworthy scanner metadata; re-exporting, re-signing, or redistributing an existing report MUST NOT advance `scanned_at`.
- **Completeness flag:** `summary.is_complete` (boolean). A missing or non-boolean `summary.is_complete` renders the attestation structurally invalid. Signers MUST set `summary.is_complete` to `false` unless coverage evidence (comparing the verified snapshot inventory against authenticated scanner execution records identifying analyzed files and any exclusions, truncations, or failures) establishes that every covered file in the submitted snapshot was inspected without omission, exclusion, truncation, or analysis failure; any contradictory scanner report or coverage evidence MUST result in `false`. Aggregate coverage percentages (which can report `100%` even when files were excluded) or overall success labels alone MUST NOT substitute for `summary.is_complete`.
- **Report binding and verbatim verdict:** `report.format` (versioned report format and interpretation profile identifier defining severity ordering, finding-count semantics, native completion/execution-status interpretation, authoritative artifact identifier mapping, suppression handling, and missing-value rules, validated against host-accepted profiles), `report.sha256` (`sha256:<64 lowercase hex>` over the exact raw report bytes), `summary.verdict` (verbatim upstream scanner recommendation string, or `null` if the scanner emits no overall label), `summary.max_severity` (highest individual finding severity string under `report.format`, or `null` if no findings or severity labels exist), and `summary.issue_count` (non-negative integer). Signers MUST derive `summary.verdict`, `summary.max_severity`, and `summary.issue_count` from the report identified by `report.sha256` according to `report.format` and `scanner.version`.
  *Informative note:* A report with zero findings and an overall risk label of `LOW` produces `summary.issue_count: 0` and `summary.max_severity: null`; an overall risk label is distinct from an individual finding's severity.

Scanner verification and admission invariants:

1. **Authentication before use:** Before using any scanner attestation (whether required or optional under host policy) to influence an admission decision or effective risk classification, verifiers MUST authenticate it using the Shared Signature Verification Procedure, validate a distinct accepted scanner semantic type identifier, confirm the `owasp.usf.skill-tree/v1` digest profile and single subject digest match, and reject structurally invalid attestations.
2. **Tighten-only semantics:** Hosts MUST establish an admission baseline risk tier independently of author-declared risk classifications and scanner assertions (host policy MUST define how absent risk declarations are treated). A declared `risk_tier` MUST NOT lower that baseline, and hosts SHOULD raise the effective tier to at least the declared tier when it is higher. A passing scanner attestation MAY satisfy a scanner-evidence requirement; it MUST NOT establish publisher trust, waive another admission requirement, reduce the baseline risk tier or any higher tier established by an independent policy check, or reverse a rejection imposed by an independent policy check.
3. **Host admission policy requirements:** Whenever host policy requires scanner evidence for admission, policy MUST define authorized combinations of signer identity, `scanner.name`, `scanner.version`, `scanner.mode`, `report.format`, and any required signer-independence constraints, alongside non-negative `max_age` and `allowed_skew` durations, completeness requirements, and a total acceptance mapping from `(summary.verdict, summary.max_severity, summary.issue_count)` (including `null` and unmatched values) to `accept`, `reject`, or `insufficient-evidence`.
   - **Eligibility:** An attestation is eligible only if it satisfies Rule 1 and matches an authorized combination configured by host policy.
   - **Passing criteria:** Verifiers MUST capture `now` once per admission evaluation; an eligible attestation qualifies as passing only if it satisfies freshness (`now - max_age <= scanned_at <= now + allowed_skew`), required completeness, and `accept` criteria.
   - **Fail-closed admission:** Admission MUST fail unless configured scanner-evidence requirements are satisfied by qualifying authenticated attestations; missing, invalid, stale, or insufficient evidence MUST NOT satisfy those requirements. Multi-attestation conflict selection, stale-evidence retention, and cross-scanner aggregation are defined by host admission policy (outside the core USF v1.0 format).
   *Informative note:* Detecting withheld or replayed attestations may additionally require retained verifier state or a trusted source providing authenticated freshness and completeness guarantees; transparency-log inclusion alone does not establish that an attestation is the most recent result.
4. **Raw report integrity and consistency:** When a verifier consumes a referenced raw report as evidence, it MUST verify the raw report bytes against `report.sha256` before relying on report contents. A digest mismatch, unsupported `report.format` profile, or report parsing failure MUST disqualify that report (and MUST fail satisfaction of any host policy requiring report verification). Verifiers MUST reject the attestation as qualifying evidence if the report contradicts any authoritative subject or artifact identifier (compared against the verified skill snapshot), scanner identity, version, mode, scan-completion timestamp, `summary.verdict`, `summary.max_severity`, or `summary.issue_count` under `report.format`. When `summary.is_complete` is `true`, verifiers MUST reject the attestation as qualifying evidence if the report or other authenticated coverage evidence indicates incomplete analysis, an unsuccessful scan, omission, exclusion, truncation, or analysis failure. When a report lacks sufficient artifact identifiers to establish its association with the verified snapshot, that association relies on the authenticated signer's scan procedure, and any host policy requiring independent report-to-subject verification MUST treat absent or insufficient identifiers as insufficient evidence.
5. **Author assertions and legacy inline fields:** Author-declared `risk_tier` values and legacy inline integrity or scan fields (`content_hash`, `signature`, `scan_status`) MUST NOT independently establish publisher trust, satisfy scanner-evidence requirements, or relax host policy. If legacy inline fields appear in `SKILL.md`, their raw bytes remain part of the tree digest while being ignored for trust decisions.
6. **Signer provenance and independence:** Verifiers MAY accept scanner attestations signed directly by a scanner service or by a trusted Continuous Integration / Continuous Delivery (CI/CD) workflow identity. Host policy MUST explicitly configure the authorized signer for each accepted scanner. A scanner service or CI/CD workflow qualifies as independent scan evidence only when its scan and signing procedure is protected from modification by the submitted skill or its author; attestations signed by the skill author MUST NOT be accepted as independent scan evidence.

## Validation Requirements

The following requirements apply to manifests and verification workflows (referring to the normative procedures above):

1. Manifests SHOULD include `name`, `version`, `description`, `permissions`, and `risk_tier`. When present, `name`, `version`, and `description` MUST be non-empty strings, `permissions` MUST be a YAML mapping, and `risk_tier` MUST be one of `L0`, `L1`, `L2`, or `L3`; hosts MUST reject present fields that violate these constraints and MUST apply the `SKILL.md` frontmatter framing and YAML 1.2 Core Schema parser restrictions in Canonical YAML Manifest.
2. `permissions.network.deny` SHOULD be set to `"*"` unless an explicit exception policy exists. When `permissions.network` is present, it MUST be a mapping; when `permissions.network.allow` is present, it MUST be a sequence of non-empty strings; and when `permissions.network.deny` is `"*"`, destinations outside `permissions.network.allow` (or all destinations when `allow` is absent) are denied, with host policy permitted to impose additional restrictions.
3. Hosts verifying a skill MUST compute the `owasp.usf.skill-tree/v1` digest from the admission snapshot per Verifier-Computed Skill Tree Digest. Publishers SHOULD attach a detached signature for production distribution, and verifiers MUST follow Detached Publisher Signatures before relying on any publisher signature.
4. Verifiers MUST authenticate and structurally validate every scanner attestation used in a policy decision per External Scanner Attestations (Rule 1), and when scanner evidence is required for admission MUST additionally enforce host admission policy (Rule 3).
5. Installers and hosts MUST follow Host Staging Rule for Excluded Paths and Archive Intake and Runtime Snapshot Isolation before staging or exposing a skill directory for runtime use.

## OWASP AST Crosswalk

- [AST01](ast01.md) / [AST02](ast02.md): detached signatures over verified tree digests support publisher provenance; AST01 additionally calls for signed distribution, rejection of unsigned installations, and binding signatures to revocable publisher identities.
- [AST03](ast03.md) / [AST04](ast04.md): authenticated or independently pinned tree digests support detection of changes to `SKILL.md` author-declared permissions and security metadata; permission accuracy and runtime enforcement require separate checks.
- [AST07](ast07.md): pinned tree digests support content comparison across updates and detached scanner attestations support freshness checks without modifying the skill tree; applying AST07 update guidance additionally requires signature verification on every update.
- [AST08](ast08.md) / [AST09](ast09.md): signed scanner evidence supports scanner provenance, coverage assessment (`summary.is_complete`), and risk governance; AST08 additionally recommends exhaustive analysis and treats skill-based scanner results as advisory, with separate admission controls.
- [AST10](ast10.md): deterministic digest computation for portable skill trees; permission equivalence and enforcement during translation require separate platform-specific validation.

## Related Documents

- [AST10 - Cross-Platform Reuse](ast10.md)
- [OWASP Agentic Skills Top 10](top10.md)
- [Controls and Checklist](checklist.md)

---

*Last updated: December 2026*
