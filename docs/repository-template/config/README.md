# Public configuration and trust material

Copy `station.toml.example` to `station.toml` and replace its placeholders.  Add
the public, signed TUF root as `trust-root.json` after the offline ceremony.
`station.toml` has an exact, closed `station-config-v1` schema: unknown or
missing fields fail validation. Its Station ID, canonical Pages `/v1` base,
tool repository, immutable 40-hex tool commit, and tagged trust-root
fingerprint must exactly equal the values passed by both workflows. The
fingerprint is SHA-256 over the exact committed `trust-root.json` bytes, not a
re-serialized JSON value. The signed TUF root is authoritative: the configured
`root_threshold` must exactly equal `signed.roles.root.threshold` in that root.
Never add a root private key, timestamp key, snapshot key, targets key, signing
seed, or secret to this directory.  The `.gitignore` below is defense in depth;
the PR validator also scans file names and contents and fails closed.
Raw DER and other key containers are rejected even when renamed or placed in a
benign-looking directory. Only the documented public text/JSON configuration
files belong here.

While the protected PR workflow says `STATION_ACTIVATED: false`, keep only this
README, `.gitignore`, and the unchanged placeholder `station.toml.example`.
Adding `station.toml` or `trust-root.json` in inactive mode fails closed.
