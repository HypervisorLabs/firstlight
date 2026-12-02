# Security

Please report a vulnerability privately to hypervisor.hl@gmail.com, not in a
public issue.

## What the client protects

- **The API key.** It is sent only after the server certificate check passes.
  That check is one of: a public CA and the hostname (the default), a
  `--ca-file` CA, or a pinned SHA-256 (`--fingerprint`). Keep the key file at
  mode 0600.
- **Per-action signer verification.** The client checks that the signature
  over each record recovers an address. It does not decide whether that
  address is allowed to act for an account: compare the signer with the keys
  you expect.
- **Input from the network.** Anything from the server is treated as
  untrusted. Frame sizes are bounded, malformed records are skipped and
  logged, and the checkpoint never points past data on disk.
