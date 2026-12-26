/*
 * ccecdh_compute_shared_secret must refuse a private and a public key on different
 * curves (SP 800-56A: both parties use the same domain parameters) and leave the
 * output alone.
 *
 * Build and run from the repository root (on an aarch64 host add -D__arm64__ so
 * cc_unit is 64-bit). The post-quantum sources are left out, this test does not use them:
 *   clang -fsanitize=address,undefined -fno-sanitize-recover=all -w \
 *     -Iinclude $(sed -n '/set(corecrypto_sources/,/^)/p' CMakeLists.txt \
 *     | grep 'src/' | grep -vE 'cckem|ccmlkem|cckyber|ccmldsa|ccxwing' | tr -d '\t ' | sort -u) \
 *     tests/standalone/ecdh_curve_mismatch.c -o ecdh_curve_mismatch && ./ecdh_curve_mismatch
 */
#include <corecrypto/cc_error.h>
#include <corecrypto/ccec.h>
#include <corecrypto/ccrng.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void check(int condition, const char* what) {
	if (!condition) {
		printf("FAIL %s\n", what);
		failures++;
	}
}

static void check_pair(const char* what, ccec_full_ctx_t mine, ccec_full_ctx_t theirs, int want, struct ccrng_state* rng) {
	uint8_t out[66], untouched[66];
	memset(out, 0xaa, sizeof out);
	memset(untouched, 0xaa, sizeof untouched);
	size_t len = sizeof out;
	const int rc = ccecdh_compute_shared_secret(mine, ccec_ctx_pub(theirs), &len, out, rng);
	check(rc == want, what);
	if (want != CCERR_OK)
		check(len == sizeof out && !memcmp(out, untouched, sizeof out), "output written for mismatched curves");
}

int main(void) {
	int err = 0;
	struct ccrng_state* rng = ccrng(&err);

	ccec_full_ctx_decl_cp(ccec_cp_256(), a256);
	ccec_full_ctx_decl_cp(ccec_cp_256(), b256);
	ccec_full_ctx_decl_cp(ccec_cp_384(), a384);
	if (ccec_generate_key(ccec_cp_256(), rng, a256) || ccec_generate_key(ccec_cp_256(), rng, b256) ||
	    ccec_generate_key(ccec_cp_384(), rng, a384)) {
		printf("FAIL key generation\n");
		return 1;
	}

	/* P-224 and P-256 take the same number of units. Key generation refuses P-224, so only its
	 * curve is set, which is all the check reads before it returns. */
	ccec_full_ctx_decl_cp(ccec_cp_224(), a224);
	memset(a224, 0, sizeof a224);
	ccec_ctx_cp(a224) = ccec_cp_224();

	check_pair("P-224 private key, P-256 public key", a224, b256, CCERR_PARAMETER, rng);
	check_pair("P-256 private key, P-224 public key", a256, a224, CCERR_PARAMETER, rng);
	check_pair("P-256 with P-256", a256, b256, CCERR_OK, rng);
	check_pair("P-384 private key, P-256 public key", a384, b256, CCERR_PARAMETER, rng);
	check_pair("P-256 private key, P-384 public key", a256, a384, CCERR_PARAMETER, rng);

	printf("%d failure(s)\n", failures);
	return failures != 0;
}
