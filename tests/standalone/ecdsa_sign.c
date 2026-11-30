/*
 * ccec_sign: ECDSA signatures made by the library verify with ccec_verify (itself checked against
 * RFC 6979 in ecdsa_rfc6979.c) for digests shorter than, as long as and longer than the group order;
 * they are randomized, fail when the digest or the signature is changed, and a failing random number
 * generator, a zero-only one or a buffer too small for the DER encoding is reported as an error
 * that leaves the buffer alone: every buffer length is tried against an exactly sized heap block.
 * P-256 and P-384.
 *
 * Build and run from the repository root (on an aarch64 host add -D__arm64__ so cc_unit is 64-bit):
 *   clang -fsanitize=address,undefined -fno-sanitize-recover=all -w \
 *     -Iinclude $(sed -n '/set(corecrypto_sources/,/^)/p' CMakeLists.txt \
 *     | grep 'src/' | tr -d '\t ' | sort -u) tests/standalone/ecdsa_sign.c \
 *     -o /tmp/ecdsa_sign && /tmp/ecdsa_sign
 */
#include <corecrypto/ccec.h>
#include <corecrypto/ccrng.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;

static void fail(const char* curve, const char* what) {
	printf("FAIL %s: %s\n", curve, what);
	failures++;
}

/* A generator that fails, or fills with a constant byte. */
struct scripted_rng {
	struct ccrng_state rng;
	int fail;
	uint8_t fill;
};

static int scripted_generate(struct ccrng_state* rng, size_t len, void* out) {
	struct scripted_rng* s = (struct scripted_rng*)rng;
	memset(out, s->fill, len);
	return s->fail ? -1 : 0;
}

static void check_curve(const char* name, ccec_const_cp_t cp) {
	int err = 0;
	struct ccrng_state* rng = ccrng(&err);
	ccec_full_ctx_decl_cp(cp, key);
	if (ccec_generate_key(cp, rng, key) != 0) {
		fail(name, "ccec_generate_key");
		return;
	}
	uint8_t pubbytes[1 + 2 * 66];
	const size_t pub_len = ccec_export_pub_size(ccec_ctx_pub(key));
	ccec_export_pub(ccec_ctx_pub(key), pubbytes);
	ccec_pub_ctx_decl_cp(cp, pub);
	if (ccec_import_pub(cp, pub_len, pubbytes, pub) != 0) {
		fail(name, "public key import");
		return;
	}

	/* digest lengths: below, at and above the order's size (32 bytes for P-256, 48 for P-384) */
	static const size_t lengths[] = {16, 20, 28, 32, 48, 64};
	uint8_t digest[64];
	for (size_t i = 0; i < sizeof digest; i++)
		digest[i] = (uint8_t)(i * 37 + 11);

	for (size_t li = 0; li < sizeof lengths / sizeof lengths[0]; li++) {
		const size_t dl = lengths[li];
		uint8_t sig[2 + 2 * (2 + 1 + 66) + 8];
		size_t sig_len = sizeof sig;
		char what[96];

		if (ccec_sign(key, dl, digest, &sig_len, sig, rng) != 0) {
			snprintf(what, sizeof what, "ccec_sign failed for a %zu byte digest", dl);
			fail(name, what);
			continue;
		}
		if (sig_len < 8 || sig_len > sizeof sig || sig[0] != 0x30 || sig[1] != sig_len - 2 || sig[2] != 0x02) {
			snprintf(what, sizeof what, "the %zu byte digest's signature is not a DER SEQUENCE of two INTEGERs", dl);
			fail(name, what);
			continue;
		}
		bool valid = false;
		if (ccec_verify(pub, dl, digest, sig_len, sig, &valid) != 0 || !valid) {
			snprintf(what, sizeof what, "a signature of a %zu byte digest does not verify", dl);
			fail(name, what);
		}

		/* a changed digest (its first byte) */
		uint8_t other[64];
		memcpy(other, digest, sizeof other);
		other[0] ^= 0x80;
		valid = true;
		if (ccec_verify(pub, dl, other, sig_len, sig, &valid) == 0 && valid) {
			snprintf(what, sizeof what, "the signature of a %zu byte digest verifies for a changed digest", dl);
			fail(name, what);
		}

		/* a changed signature: the last byte (low byte of s) */
		uint8_t bad[sizeof sig];
		memcpy(bad, sig, sig_len);
		bad[sig_len - 1] ^= 1;
		valid = true;
		if (ccec_verify(pub, dl, digest, sig_len, bad, &valid) == 0 && valid) {
			snprintf(what, sizeof what, "a changed signature of a %zu byte digest verifies", dl);
			fail(name, what);
		}
	}

	/* randomized: two signatures of one digest differ, and both verify */
	uint8_t s1[2 + 2 * (2 + 1 + 66)], s2[sizeof s1];
	size_t l1 = sizeof s1, l2 = sizeof s2;
	bool v1 = false, v2 = false;
	if (ccec_sign(key, 32, digest, &l1, s1, rng) != 0 || ccec_sign(key, 32, digest, &l2, s2, rng) != 0)
		fail(name, "second ccec_sign failed");
	else {
		if (l1 == l2 && !memcmp(s1, s2, l1))
			fail(name, "two signatures of one digest are identical");
		if (ccec_verify(pub, 32, digest, l1, s1, &v1) != 0 || !v1 || ccec_verify(pub, 32, digest, l2, s2, &v2) != 0 || !v2)
			fail(name, "one of two signatures does not verify");
	}

	/* a different key does not verify the signature */
	ccec_full_ctx_decl_cp(cp, key2);
	if (ccec_generate_key(cp, rng, key2) == 0) {
		uint8_t b2[1 + 2 * 66];
		ccec_export_pub(ccec_ctx_pub(key2), b2);
		ccec_pub_ctx_decl_cp(cp, pub2);
		bool valid = true;
		if (ccec_import_pub(cp, pub_len, b2, pub2) == 0 && ccec_verify(pub2, 32, digest, l1, s1, &valid) == 0 && valid)
			fail(name, "a signature verifies under another public key");
	}

	/* error paths: a failing generator and an all-zero one are errors, not a signature */
	struct scripted_rng bad_rng = {.rng = {.generate = scripted_generate}, .fail = 1, .fill = 0x01};
	uint8_t sig[2 + 2 * (2 + 1 + 66)];
	size_t sig_len = sizeof sig;
	if (ccec_sign(key, 32, digest, &sig_len, sig, &bad_rng.rng) == 0)
		fail(name, "an RNG failure was not reported");
	bad_rng.fail = 0;
	bad_rng.fill = 0;
	sig_len = sizeof sig;
	if (ccec_sign(key, 32, digest, &sig_len, sig, &bad_rng.rng) == 0)
		fail(name, "an all-zero RNG produced a signature");

	/*
	 * Every buffer length from 0 up to the longest encoding, in a heap block of exactly that size (ASAN
	 * catches a write on either side): a signature that is made verifies and fits; otherwise the call is an
	 * error that leaves *sig_len and the buffer as they were.
	 */
	const size_t max_der = 2 + 2 * (2 + 1 + ccec_cp_prime_size(cp));
	size_t made = 0, refused = 0;
	for (size_t len = 0; len <= max_der + 2; len++) {
		for (int rep = 0; rep < 4; rep++) {
			uint8_t* buf = malloc(len ? len : 1);
			memset(buf, 0xA5, len);
			size_t got = len;
			char what[96];
			if (ccec_sign(key, 32, digest, &got, buf, rng) == 0) {
				bool valid = false;
				if (got > len || ccec_verify(pub, 32, digest, got, buf, &valid) != 0 || !valid) {
					snprintf(what, sizeof what, "a signature into a %zu byte buffer is not a valid one", len);
					fail(name, what);
				}
				made++;
			} else {
				bool untouched = got == len;
				for (size_t i = 0; i < len; i++)
					untouched = untouched && buf[i] == 0xA5;
				if (!untouched) {
					snprintf(what, sizeof what, "a refused %zu byte buffer or its length was changed", len);
					fail(name, what);
				}
				if (len >= max_der) {
					snprintf(what, sizeof what, "a %zu byte buffer, the longest encoding, was refused", len);
					fail(name, what);
				}
				refused++;
			}
			free(buf);
		}
	}
	if (made == 0 || refused == 0)
		fail(name, "the buffer sweep did not see both a made and a refused signature");

	/* a buffer of exactly the length of a signature that was made holds a signature of that length */
	for (int rep = 0; rep < 8; rep++) {
		uint8_t big[2 + 2 * (2 + 1 + 66)];
		size_t exact = sizeof big;
		if (ccec_sign(key, 32, digest, &exact, big, rng) != 0) {
			fail(name, "signing into a large buffer failed");
			break;
		}
		/* the next signature has its own length: sign until one of a length the buffer is exactly sized for */
		bool fitted = false;
		for (int tries = 0; tries < 64 && !fitted; tries++) {
			uint8_t* buf = malloc(exact);
			size_t got = exact;
			if (ccec_sign(key, 32, digest, &got, buf, rng) == 0) {
				bool valid = false;
				if (got > exact || ccec_verify(pub, 32, digest, got, buf, &valid) != 0 || !valid)
					fail(name, "a signature into an exactly sized buffer is not a valid one");
				fitted = got == exact;
			}
			free(buf);
		}
		if (!fitted)
			fail(name, "a buffer of exactly the length of a made signature never held one");
	}
}

int main(void) {
	alarm(300);
	check_curve("P-256", ccec_cp_256());
	check_curve("P-384", ccec_cp_384());
	printf("%d failure(s)\n", failures);
	return failures != 0;
}
