# Basic JavaScript Example

### Encrypt, sign, decrypt, and verify a payload

This example generates an ML-DSA-65 key pair with the Web Crypto API, exports the key material in the formats expected by this package, encrypts and signs a frame, then decrypts and verifies it.

The runtime must support Web Crypto ML-DSA-65, including the "raw-seed" and "raw-public" key formats. The package uses the private-key seed for signing and the public-key bytes for verification.

## Run

From the monorepo root:

```bash
npm install
npm run build
npm run start --workspace @moq-secure/example-basic
```

Expected output:

```text
Hello from an ML-DSA-signed MoQ frame!
```

## Source

The example implementation is in:

```text
src/index.ts
```
