/*
 * RSA key arithmetic works in stack arrays sized from the modulus, so a key from
 * untrusted DER must have a size limit: ccrsa_import_pub and ccrsa_init_pub accept
 * up to 16384 bits and refuse more. Without the limit a large enough modulus
 * overflows the stack.
 *
 * Build and run from the repository root (on an aarch64 host add -D__arm64__ so
 * cc_unit is 64-bit). The post-quantum sources are left out, this test does not use them:
 *   clang -fsanitize=address,undefined -fno-sanitize-recover=all -w \
 *     -Iinclude $(sed -n '/set(corecrypto_sources/,/^)/p' CMakeLists.txt \
 *     | grep 'src/' | grep -vE 'cckem|ccmlkem|cckyber|ccmldsa|ccxwing' | tr -d '\t ' | sort -u) \
 *     tests/standalone/ccrsa_modulus_limit.c -o ccrsa_modulus_limit && ./ccrsa_modulus_limit
 */
#include <corecrypto/cc_error.h>
#include <corecrypto/ccrsa.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

/* SEQUENCE { INTEGER n of mod_len octets starting with top, INTEGER 65537 } */
static uint8_t* make_der(size_t mod_len, uint8_t top, size_t zeros, size_t* der_len) {
	const size_t pad = zeros + (top >> 7);
	const size_t int_len = mod_len + pad;
	const size_t body = 6 + int_len + 5;
	uint8_t* der = malloc(6 + body);
	uint8_t* p = der;
	*p++ = 0x30;
	*p++ = 0x84;
	for (int shift = 24; shift >= 0; shift -= 8)
		*p++ = (uint8_t)(body >> shift);
	*p++ = 0x02;
	*p++ = 0x84;
	for (int shift = 24; shift >= 0; shift -= 8)
		*p++ = (uint8_t)(int_len >> shift);
	memset(p, 0, pad);
	p += pad;
	memset(p, 0xff, mod_len);
	p[0] = top;
	p += mod_len;
	static const uint8_t e[] = {0x02, 0x03, 0x01, 0x00, 0x01};
	memcpy(p, e, sizeof e);
	*der_len = (size_t)(p + sizeof e - der);
	return der;
}

static void check_import(const char* what, size_t mod_len, uint8_t top, int want) {
	size_t der_len = 0;
	uint8_t* der = make_der(mod_len, top, 0, &der_len);
	const cc_size cap = ccn_nof_size(mod_len);
	ccrsa_pub_ctx* key = calloc(1, ccrsa_pub_ctx_size(ccn_sizeof_n(cap)));
	ccrsa_ctx_n(key) = cap;
	/* the size functions report 0 above the limit, and a size for anything else */
	const int refused = want != CCERR_OK;
	if ((ccder_decode_rsa_pub_n(der, der + der_len) == 0) != refused ||
	    (ccder_decode_rsa_pub_x509_n(der, der + der_len) == 0) != refused ||
	    (ccrsa_import_pub_n(der_len, der) == 0) != refused) {
		printf("FAIL %s: size functions\n", what);
		fflush(stdout);
		failures++;
	}
	const int rc = ccrsa_import_pub(key, der_len, der);
	if (rc != want) {
		printf("FAIL %s: rc=%d, want %d\n", what, rc, want);
		failures++;
	}
	free(key);
	free(der);
}

/* zero octets before the number count neither against the limit nor into the size */
static void check_padded(void) {
	size_t der_len = 0;
	uint8_t* der = make_der(256, 0xff, (size_t)1 << 20, &der_len);
	const cc_size want = ccn_nof_size(256);
	if (ccder_decode_rsa_pub_n(der, der + der_len) != want ||
	    ccder_decode_rsa_pub_x509_n(der, der + der_len) != want ||
	    ccrsa_import_pub_n(der_len, der) != want) {
		printf("FAIL zero-padded 2048 bits: size functions\n");
		fflush(stdout);
		failures++;
	}
	ccrsa_pub_ctx* key = calloc(1, ccrsa_pub_ctx_size(ccn_sizeof_n(want)));
	ccrsa_ctx_n(key) = want;
	if (ccrsa_import_pub(key, der_len, der) != CCERR_OK) {
		printf("FAIL zero-padded 2048 bits: import\n");
		fflush(stdout);
		failures++;
	}
	free(key);
	free(der);
}

int main(void) {
	check_padded();
	check_import("2048 bits", 256, 0xff, CCERR_OK);
	check_import("16384 bits", 2048, 0xff, CCERR_OK);
	check_import("16385 bits", 2049, 0x01, CCERR_PARAMETER);

	const cc_size n = ccn_nof(16384) + 1;
	ccrsa_pub_ctx* key = calloc(1, ccrsa_pub_ctx_size(ccn_sizeof_n(n)));
	cc_unit* m = calloc(n, sizeof *m);
	cc_unit* e = calloc(n, sizeof *e);
	memset(m, 0xff, ccn_sizeof_n(n));
	e[0] = 65537;
	ccrsa_ctx_n(key) = n;
	if (ccrsa_init_pub(key, m, e) != CCERR_PARAMETER) {
		printf("FAIL ccrsa_init_pub accepted a modulus above the limit\n");
		failures++;
	}
	free(key);
	free(m);
	free(e);

	/* last: without the limit this one crashes */
	fflush(stdout);
	check_import("64 Mbit modulus", (size_t)8 << 20, 0xff, CCERR_PARAMETER);

	printf("%d failure(s)\n", failures);
	return failures != 0;
}
