# Content-addressed generated objects

Record objects and search shards are generated beneath `v1/`; do not place
hand-authored files in a source `objects/` directory.  Source capsule bytes use
the separate `artifacts/blake3/` layout documented in `artifacts.md`.
