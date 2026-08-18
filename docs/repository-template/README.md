# Station repository template

This directory is a copyable starting point for one Astrid/AOS Station.
Copy its contents into a dedicated GitHub repository; do not point two Station
identities at the same repository.  The template intentionally contains no
repository identity, signing key, root private key, or secret.  Until the
`REPLACE_*` values and tool commit are replaced, the workflows fail closed.

## Required substitutions

Before enabling Actions, replace every placeholder in `config/station.toml`, the
workflow `STATION_TOOL_REPOSITORY`/`STATION_TOOL_SHA` values, and the Pages URL.
`STATION_TOOL_SHA` must be a full 40-hex commit, never a tag or branch.  Pin the
same reviewed commit in every workflow. Both workflows pass the configured
Station ID, canonical Pages `/v1` base, tool repository and commit, and
trust-root fingerprint to the source validator; any mismatch with the exact
closed `station-config-v1` schema fails before generation. The root fingerprint
is SHA-256 over the exact committed `config/trust-root.json` bytes. Supply only the public trust-root
metadata at `config/trust-root.json`; root private keys stay in an offline
ceremony.  The signing workflow consumes one-line-per-key, unwrapped
base64-encoded DER role-key secrets (`TUF_TARGETS_SIGNING_KEYS_B64`,
`TUF_SNAPSHOT_SIGNING_KEYS_B64`, and `TUF_TIMESTAMP_SIGNING_KEYS_B64`) in an
approved Environment, or an equivalent external HSM integration.

The immutable workflow values are base-owned review policy. PRs may not change
workflow files or repository validation/DCO scripts; make deliberate policy
changes through the separately protected maintainer path, then pin the reviewed
base before accepting ordinary content PRs. PR validation uses
`pull_request_target`, checks out the exact base SHA, and treats explicit
base/head archives as data. It executes only base-owned Python validators and
the reviewed, commit-pinned Station tool. The station-tool build uses exact
Rust 1.88.0, matching this workspace's declared minimum and locked graph.

The copied template starts with the protected workflow value
`STATION_ACTIVATED: false`. This explicit inactive mode permits documentation
and governance PRs without a trust root, but only while `config/station.toml`
and `config/trust-root.json` are absent, every publication/event/namespace and
artifact root is empty, and `config/station.toml.example` retains every exact
`REPLACE_*` placeholder. The base-owned workflow validates both base and head
as scaffolds and does not fetch or execute a Station tool. Activation is a
separately protected maintainer change: install the public configuration/root,
replace the immutable workflow pins, and set `STATION_ACTIVATED: true`
together. Activated PR validation then requires exact bindings and the pinned
Station tool. Pages publication never has a scaffold mode and remains
fail-closed until activation is complete.

Configure the following repository controls before the first publication (the
placeholder CODEOWNERS and pull-request checklist are included):

1. Protect `main`: require pull requests, the PR validation workflow, the
   signed-metadata/TUF check, and two human reviewers for record or namespace
   changes.  Disallow force-pushes and branch deletion.
2. Create the `tuf-signing` Environment with required reviewers and the three
   explicit role-key secrets named above (one unwrapped base64 DER key per
   line).  Create the separate `github-pages` Environment with the deployment
   reviewer gate.  Do not put a root private key in Actions secrets; every
   role threshold must be met by distinct authorized key lines, otherwise
   signing fails closed.
3. Complete the offline root ceremony and commit only its public signed
   `config/trust-root.json`.  Record the ceremony transcript and key-holder
   fingerprints outside this repository. `trust.root_threshold` is a checked
   projection of the signed root role threshold; the TUF root is authoritative.
4. Review `OPERATIONS.md` and verify the pinned tool's `validate`, `generate`,
   `acquire-previous`, and `sign-pages` invocations before enabling the Pages workflow.  The
   generator intentionally emits unsigned `_tuf-input/` files; only
   `sign-pages` output is deployable.

## Layout

The typed directories below intentionally start empty.  Keep prose outside
those directories; see `layout/` for the checked-in record, event, namespace,
object, and metadata notes.  This keeps a fresh copy valid for the generator,
which accepts only canonical JSON in reserved data directories.

* `records/` contains immutable publication records.  A coordinate may be
  added once; a different digest at the same `(station_id, namespace, name,
  version)` is equivocation.
* `events/` contains signed `station-event-v1` objects.  Files are append-only
  and hash chained; lifecycle bodies are never edited in place.
* `namespaces/` contains typed namespace claims and ownership transfers.
* `artifacts/blake3/<prefix>/<digest>.capsule` contains the exact Pages-owned
  capsule bytes required by every record.  These objects are append-only,
  limited to 50 MiB, and validated against every sealed digest and size before
  generation.  See `layout/artifacts.md`.
* The signer emits `v1/<version>.root.json`, `v1/<version>.snapshot.json`,
  `v1/<version>.targets.json`, and `v1/timestamp.json`.  These TUF trust roles
  must contain real threshold signatures.  The generator's `_tuf-input/`
  directory is unsigned and is never published.
* `config/` contains public identity/configuration only.  `config/station.toml`
  binds the Station ID and Pages/release URLs; it must not contain private keys.

The source tree is a strict allowlist. Expected UTF-8 governance, configuration,
workflow, layout, Python validator/test, and typed JSON files are allowed;
arbitrary files and binary extensions are rejected. Key-like extensions and
directories (`.der`, `.key`, `.pem`, `.p12`, `.pfx`, `.jwk`, key/secret/private
directories, and related forms) are forbidden regardless of filename or
content. The only opaque binary input is a canonical, bounded
`artifacts/blake3/<prefix>/<digest>.capsule` object. The protected workflow runs
this guard before generation, and generation copies/signs only validated typed
objects and capsule targets—not source governance or incidental files.

## Anonymous read path

Clients consume the signed sparse Pages tree and its content-addressed capsule
targets beneath `https://OWNER.github.io/REPOSITORY/v1/artifacts/...`.  The
configured Station base is the canonical Pages `/v1` URL.  They do **not** use the GitHub
API, repository search, mutable labels, or an unsigned raw file.  Pages/CDN
eventual consistency is handled by verifying a complete TUF generation and
retrying a bounded number of times.

The signing job authenticates the currently deployed TUF roles against the
committed bootstrap root and always supplies their exact bytes through
`sign-pages --previous`. The only omission is a manually dispatched first
deployment with `bootstrap=true`, all online role versions set to `1`, no
public timestamp, and authenticated API evidence that neither a Pages site nor
a prior `github-pages` deployment exists. A timestamp outage alone never grants
bootstrap authority.

## Operational boundaries

The workflows generate and verify metadata; they do not create a GitHub
repository, mint root keys, or bypass branch protection.  Emergency revoke,
tombstone, and mirror operations remain signed event-envelope changes reviewed
under the procedure in `docs/OPERATIONS.md`.  Every generated
tree is reproducible from a commit-pinned tool and archived with its hashes
before deployment.

### Security limitation

The `tuf-signing` Environment is an authorized catalog-signing boundary.  A
compromised or improperly approved run can sign malicious catalog state; TUF
protects clients from mirror tampering and rollback, not from an authorized
signer making a false statement.  Keep targets/snapshot signing offline or
behind an independently controlled HSM for stronger assurance.  The workflow
does two clean generations and compares sorted SHA-256 manifests before
signing, but that is reproducibility evidence rather than independent review.
