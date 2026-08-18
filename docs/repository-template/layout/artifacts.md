# Pages-owned capsule artifacts

Every publication record requires the exact capsule object at
`artifacts/blake3/<first-two-hex>/<64-hex>.capsule`.  Publication preparation
writes this object atomically before its record.  Never edit or delete an
accepted object, and do not add unreferenced objects.  The validator enforces a
50 MiB maximum, canonical path, record size, and every sealed digest.

Generation copies each accepted object to the same path beneath `v1/` and
includes it as a signed TUF target.  The record's mandatory Station locator is
derived from the canonical Pages `/v1` base.  An `AddMirror` event may add a
transport alternative but cannot replace or change the Pages-owned bytes.

This canonical capsule path is the source allowlist's only opaque binary form.
Do not place raw keys, DER blobs, build intermediates, or arbitrary binaries
beside it or disguise them with approved text extensions; validation fails
before any Pages target is generated.
