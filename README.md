# Darling-CoreCrypto

Rewrite of Apple CoreCrypto for the Darling project.

## Post-quantum support

The library also provides Apple-compatible interfaces for the NIST
post-quantum algorithms:

- **ML-KEM** (`ccmlkem.h`, `cckem.h`): ML-KEM-768 and ML-KEM-1024.
- **ML-DSA** (`ccmldsa.h`): ML-DSA-65 and ML-DSA-87, including context strings,
  HashML-DSA prehashing, import/export, and fault canaries.
- **X-Wing** (`ccxwing.h`): the hybrid ML-KEM-768 + X25519 KEM.
- **Kyber** (`cckyber.h`): legacy Kyber-768 and Kyber-1024, for compatibility
  with older callers.

The portable C backends are vendored under `src/pqc/` from PQClean (CC0) and
are documented in `THIRD_PARTY_NOTICES.md`. No Apple corecrypto source was
used for these implementations.

## Testing

The `ENABLE_TESTS` CMake option builds the tests. They need the `tests/ctest` submodule, and a `python` command with the [`cryptography`](https://pypi.org/project/cryptography/) module, which generates some of the test data.

To test on your Linux or macOS host, without Darling:

```sh
git submodule update --init
cmake -S . -B build -DENABLE_TESTS=ON
cmake --build build
(cd build && ctest --output-on-failure)
build/tests/test_corecrypto
```

`ctest` runs the post-quantum and FIPS 202 known-answer tests. `test_corecrypto` has the other tests and isn't registered with CTest, so run it yourself. Nothing here is installed into Darling.

To test inside Darling, configure the [Darling build](https://docs.darlinghq.org/build-instructions.html) with `-DENABLE_TESTS=ON`. After installing, the programs are in `/usr/libexec`:

```sh
darling shell /usr/libexec/test_corecrypto
darling shell /usr/libexec/test_pqc_vectors
darling shell /usr/libexec/test_fips202
```
