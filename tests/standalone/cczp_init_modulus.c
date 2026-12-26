/*
 * cczp_init must refuse a modulus that cczp_mod cannot reduce by: zero, and a
 * power of the unit base (one included), whose Barrett reciprocal (HAC 14.42)
 * does not fit in n + 1 units. Even moduli reduce correctly and stay accepted.
 *
 * Build and run from the repository root (on an aarch64 host add -D__arm64__ so
 * cc_unit is 64-bit). The post-quantum sources are left out, this test does not use them:
 *   clang -fsanitize=address,undefined -fno-sanitize-recover=all -w \
 *     -Iinclude $(sed -n '/set(corecrypto_sources/,/^)/p' CMakeLists.txt \
 *     | grep 'src/' | grep -vE 'cckem|ccmlkem|cckyber|ccmldsa|ccxwing' | tr -d '\t ' | sort -u) \
 *     tests/standalone/cczp_init_modulus.c -o cczp_init_modulus && ./cczp_init_modulus
 */
#include <corecrypto/cc_error.h>
#include <corecrypto/ccrsa.h>
#include <corecrypto/cczp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#if CCN_UNIT_SIZE == 8
static void check(const char* what, cc_size n, cc_unit low, cc_unit high, int want) {
	cc_unit space[16];
	cczp_t zp;
	memset(space, 0, sizeof space);
	zp.u = space;
	CCZP_N(zp) = n;
	CCZP_PRIME(zp)[0] = low;
	if (n > 1)
		CCZP_PRIME(zp)[n - 1] = high;
	const int rc = cczp_init(zp);
	if (rc != want) {
		printf("FAIL %s: rc=%d, want %d\n", what, rc, want);
		fflush(stdout);
		failures++;
		return;
	}
	if (rc != CCERR_OK)
		return;

	/* reduce a value below m^2 and compare with the compiler's division */
	const unsigned __int128 m = (unsigned __int128)high << 64 | low;
	const cc_unit x[4] = {0x0123456789abcdefULL, 0xfedcba9876543210ULL, 0, 0};
	const unsigned __int128 want_r = ((unsigned __int128)x[1] << 64 | x[0]) % m;
	cc_unit r[2];
	cczp_mod(zp.zp, r, x, NULL);
	if (r[0] != (cc_unit)want_r || r[1] != (cc_unit)(want_r >> 64)) {
		printf("FAIL %s: wrong remainder\n", what);
		fflush(stdout);
		failures++;
	}
}
#endif

int main(void) {
#if CCN_UNIT_SIZE == 8
	check("odd modulus", 2, 0x123456789abcdef1ULL, 3, CCERR_OK);
	check("even modulus", 2, 0x123456789abcdef0ULL, 3, CCERR_OK);
	check("top unit one, low unit set", 2, 1, 1, CCERR_OK);
	check("3 * 2^64", 2, 0, 3, CCERR_OK);
	check("2^64", 2, 0, 1, CCERR_PARAMETER);

	/* an RSA public key with the modulus 2^64 */
	static const uint8_t der[] = {0x30, 0x10, 0x02, 0x09, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x03, 0x01, 0x00, 0x01};
	ccrsa_pub_ctx* key = calloc(1, ccrsa_pub_ctx_size(ccn_sizeof_n(2)));
	ccrsa_ctx_n(key) = 2;
	const int rc = ccrsa_import_pub(key, sizeof der, der);
	if (rc != CCERR_PARAMETER) {
		printf("FAIL RSA import of 2^64: rc=%d\n", rc);
		fflush(stdout);
		failures++;
	}
	free(key);
	check("one", 1, 1, 0, CCERR_PARAMETER);
	check("one in two units", 2, 1, 0, CCERR_PARAMETER);
	/* last: without the check this one reads outside the reciprocal's scratch */
	check("zero", 2, 0, 0, CCERR_PARAMETER);
#else
	printf("skipped: needs 64-bit cc_unit\n");
#endif

	printf("%d failure(s)\n", failures);
	return failures != 0;
}
