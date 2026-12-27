# Test-only TLS fixtures (never trust these)

Used by `tests/e2e_fixture.rs` for an in-process fixture server. The private key
is public on purpose: it protects nothing.

- `ca.pem`: a self-signed test CA (EC P-256, valid 100 years). Its private key was
  deleted after signing, so no other certificate can be issued under it.
- `server.pem` / `server.key`: the fixture server's certificate (EC P-256, SAN
  `DNS:localhost` only, EKU serverAuth, valid 100 years), signed by `ca.pem`.

Regenerate (then nothing else changes: the tests compute the pin themselves):

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 36500 \
  -subj "/CN=firstlight test CA (fixture only, never trust)" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" -out ca.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server.key
openssl req -new -key server.key -subj "/CN=localhost" -out server.csr
printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
  "extendedKeyUsage=serverAuth" "subjectAltName=DNS:localhost" \
  "authorityKeyIdentifier=keyid" "subjectKeyIdentifier=hash" > ext.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 36500 \
  -sha256 -extfile ext.cnf -out server.pem
rm -f server.csr ext.cnf ca.srl ca.key
```

# Multi-signature actions

`multi_sig_sdk.jsonl`: three actions of a made-up multi-signature account, made
and signed with Hyperliquid's own Python SDK (`hyperliquid-python-sdk` 0.24.1,
`sign_multi_sig_l1_action_payload`, `sign_multi_sig_user_signed_action_payload`,
`sign_multi_sig_action`). The signers' keys are the bytes `11`, `22` and `33`, 32
times each. `action` is the msgpack of the action, `signers` who signed it.
