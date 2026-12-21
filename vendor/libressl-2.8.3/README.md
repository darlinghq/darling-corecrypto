# Vendored LibreSSL 2.8.3 sources

Two files, copied unmodified from the `darling-libressl` repository (the
`src/external/libressl-2.8.3` submodule of the Darling superproject). Both are the
same blob at the commit they were taken from,
`470abfc79fc4c5c704c5cc1a978b8d88a1461ebc`, and at the commit the superproject
currently pins, `d54701dcbeb6f82ac09c9fc2b4bc920f972230c2`, so either reference
identifies the same bytes. The OpenBSD revision ids are in the first line of each
file.

Provenance: both files are the ones in the LibreSSL 2.8.3 release (OpenBSD LibreSSL mirror,
cdn.openbsd.org/pub/OpenBSD/LibreSSL/). The hashes below are of the vendored blobs and can be
checked with one `sha256sum` against a checkout of this repository or of `darling-libressl`:

| file | SHA-256 |
|---|---|
| `crypto/chacha/chacha-merged.c` | `3accba3b7b9c45ff186bbd9b2def318e04ee2a876163395a2690bb9b75d7efbc` |
| `crypto/poly1305/poly1305-donna.c` | `21c66b7a7a2620c3fa422ff6cfa0e830769a8bd03987ab0361b9342456d41f28` |

| file | origin | licence |
|---|---|---|
| `crypto/chacha/chacha-merged.c` | D. J. Bernstein, chacha-merged.c version 20080118 | public domain |
| `crypto/poly1305/poly1305-donna.c` | Andrew Moon, poly1305-donna | public domain |

They are `#include`d by `src/ccchacha20poly1305.c` (they define `static` functions)
and are not listed in `corecrypto_sources`.

Why source files and not `libcrypto.dylib`: libcorecrypto is a libSystem
sub-library, and LibreSSL's libcrypto sits above libSystem, so linking it would be
a dependency cycle and would load libcrypto into every process.

Only public-domain files are vendored on purpose. The rest of LibreSSL's
ChaCha/Poly1305 glue is ISC, and files such as `cmac/cmac.c`, `evp/*` and
`bn/bn_const.c` carry the OpenSSL licence with its advertising clause, which is
not compatible with this repository's GPL-3; none of them is used here.
To update: copy the two files from the newer commit and bump the commit above.
