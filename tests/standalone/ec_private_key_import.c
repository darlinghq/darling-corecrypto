/*
 * ccec_der_import_priv and ccec_der_import_priv_keytype read ECPrivateKey (RFC 5915),
 * with and without its optional curve name and public key. The keys are those of
 * RFC 6979 A.2.4 to A.2.7.
 *
 * Build and run from the repository root (on an aarch64 host add -D__arm64__ so
 * cc_unit is 64-bit). The post-quantum sources are left out, this test does not use them:
 *   clang -fsanitize=address,undefined -fno-sanitize-recover=all -w \
 *     -Iinclude $(sed -n '/set(corecrypto_sources/,/^)/p' CMakeLists.txt \
 *     | grep 'src/' | grep -vE 'cckem|ccmlkem|cckyber|ccmldsa|ccxwing' | tr -d '\t ' | sort -u) \
 *     tests/standalone/ec_private_key_import.c -o ec_private_key_import && ./ec_private_key_import
 */
#include <corecrypto/ccder.h>
#include <corecrypto/ccec.h>
#include <corecrypto/ccrng_system.h>
#include <stdlib.h>
#include "cc_test_shim.h"

#define OID224 "06052b81040021"
#define OID256 "06082a8648ce3d030107"
#define OID384 "06052b81040022"
#define OID521 "06052b81040023"

static const struct curve {
	const char *name, *oid, *order, *priv, *pub;
	size_t bits;
} curves[] = {
	{ "P-224", OID224, "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d",
	  "f220266e1105bfe3083e03ec7a3a654651f45e37167e88600bf257c1",
	  "0400cf08da5ad719e42707fa431292dea11244d64fc51610d94b130d6ceeab6f3debe455e3dbf85416f7030cbd94f34f2d6f232c69f3c1385a", 224 },
	{ "P-256", OID256, "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
	  "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
	  "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
	  "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299", 256 },
	{ "P-384", OID384,
	  "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
	  "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
	  "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13"
	  "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720", 384 },
	{ "P-521", OID521,
	  "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa"
	  "51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
	  "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75caa8"
	  "96eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b83538",
	  "0401894550d0785932e00eaa23b694f213f8c3121f86dc97a04e5a7167db4e5bcd3711"
	  "23d46e45db6b5d5370a7f20fb633155d38ffa16d2bd761dcac474b9a2f5023a4"
	  "00493101c962cd4d2fddf782285e64584139c2f91b47f87ff82354d6630f746a28a0"
	  "db25741b5b34a828008b22acc23f924faafbd4d33f81ea66956dfeaa2bfdfcf5", 521 },
};

static size_t unhex(uint8_t *out, const char *hex) {
	size_t len = strlen(hex) / 2;
	for (size_t i = 0; i < len; ++i) {
		unsigned byte;
		sscanf(hex + 2 * i, "%2x", &byte);
		out[i] = (uint8_t)byte;
	}
	return len;
}

/* Puts tag and length before the body, which may be in out itself. */
static size_t wrap(uint8_t *out, uint8_t tag, const uint8_t *body, size_t len) {
	uint8_t head[3] = { tag, 0x81, (uint8_t)len };
	size_t head_len = len > 0x7f ? 3 : 2;
	if (head_len == 2)
		head[1] = (uint8_t)len;
	memmove(out + head_len, body, len);
	memcpy(out, head, head_len);
	return head_len + len;
}

enum junk { NO_JUNK, IN_CURVE, IN_PUBLIC_KEY, AT_END, AFTER_KEY };

/* oid and pub are left out when NULL; unused is the first octet of the BIT STRING; junk is where a stray NULL goes. */
static size_t make_key(uint8_t *out, uint8_t version, const char *priv, const char *oid, const char *pub, uint8_t unused, enum junk junk) {
	static const uint8_t null[] = { 0x05, 0x00 };
	uint8_t body[400] = { 0x02, 0x01, version }, part[300];
	size_t len = 3, n = unhex(part, priv);
	len += wrap(body + len, 0x04, part, n);
	if (oid) {
		n = unhex(part, oid);
		if (junk == IN_CURVE) {
			memcpy(part + n, null, sizeof null);
			n += sizeof null;
		}
		len += wrap(body + len, 0xa0, part, n);
	}
	if (pub) {
		part[0] = unused;
		n = 1 + unhex(part + 1, pub);
		n = wrap(part, 0x03, part, n);
		if (junk == IN_PUBLIC_KEY) {
			memcpy(part + n, null, sizeof null);
			n += sizeof null;
		}
		len += wrap(body + len, 0xa1, part, n);
	}
	if (junk == AT_END) {
		memcpy(body + len, null, sizeof null);
		len += sizeof null;
	}
	len = wrap(out, 0x30, body, len);
	if (junk == AFTER_KEY) {
		memcpy(out + len, null, sizeof null);
		len += sizeof null;
	}
	return len;
}

/* Imports from a heap block of the exact size, so that AddressSanitizer sees any over-read. */
static int import(ccec_const_cp_t cp, const uint8_t *der, size_t len, ccec_full_ctx_t key) {
	uint8_t *copy = malloc(len ? len : 1);
	memcpy(copy, der, len);
	int result = ccec_der_import_priv(cp, len, copy, key);
	free(copy);
	return result;
}

static void good(const struct curve *c, const char *oid, const char *pub, const char *what) {
	ccec_const_cp_t cp = ccec_get_cp(c->bits);
	uint8_t der[400], expected[200], out[200], digest[32], sig[200];
	char name[100];
	size_t len = make_key(der, 1, c->priv, oid, pub, 0, NO_JUNK), n = 0;
	ccoid_t found;
	ccec_full_ctx_decl_cp(cp, key);

	snprintf(name, sizeof name, "%s %s: key type", c->name, what);
	int result = ccec_der_import_priv_keytype(len, der, &found, &n);
	size_t oid_len = oid ? unhex(expected, oid) : 0;
	CC_CHECK(name, result == 0 && n == strlen(c->priv) / 2 && (oid ? CCOID(found) && ccoid_size(found) == oid_len
	         && !memcmp(CCOID(found), expected, oid_len) : !CCOID(found)), "result %d, size %zu", result, n);

	snprintf(name, sizeof name, "%s %s: import", c->name, what);
	result = import(cp, der, len, key);
	CC_CHECK(name, result == 0, "result %d", result);
	if (result != 0)
		return;

	snprintf(name, sizeof name, "%s %s: public and private key", c->name, what);
	size_t pub_len = unhex(expected, c->pub);
	ccec_export_pub(key, out);
	int same = !memcmp(out, expected, pub_len);
	size_t priv_len = unhex(expected, c->priv);
	ccn_write_uint_padded(ccec_cp_n(cp), ccec_ctx_k(key), priv_len, out);
	CC_CHECK(name, same && !memcmp(out, expected, priv_len), "differs");

	snprintf(name, sizeof name, "%s %s: sign and verify", c->name, what);
	bool valid = false;
	size_t sig_len = sizeof sig;
	int error = 0;
	memset(digest, 0x5a, sizeof digest);
	result = ccec_sign(key, sizeof digest, digest, &sig_len, sig, ccrng(&error));
	if (result == 0)
		result = ccec_verify(key, sizeof digest, digest, sig_len, sig, &valid);
	CC_CHECK(name, result == 0 && valid, "result %d, valid %d", result, valid);
}

static void refused(const struct curve *c, const char *what, const uint8_t *der, size_t len) {
	ccec_const_cp_t cp = ccec_get_cp(c->bits);
	char name[100];
	ccec_full_ctx_decl_cp(cp, key);
	snprintf(name, sizeof name, "%s refused: %s", c->name, what);
	CC_CHECK(name, import(cp, der, len, key) != 0, "accepted");
}

int main(void) {
	uint8_t der[400];
	char zero[140];

	for (size_t i = 0; i < sizeof curves / sizeof curves[0]; ++i) {
		const struct curve *c = &curves[i];
		size_t len;

		good(c, c->oid, c->pub, "with curve and public key");
		good(c, NULL, c->pub, "without curve");
		good(c, c->oid, NULL, "without public key");
		good(c, NULL, NULL, "with the private key only");

		memset(zero, '0', sizeof zero);
		zero[strlen(c->priv)] = 0;
		refused(c, "private key 0", der, make_key(der, 1, zero, c->oid, c->pub, 0, NO_JUNK));
		refused(c, "private key equal to the order", der, make_key(der, 1, c->order, c->oid, c->pub, 0, NO_JUNK));
		refused(c, "version 2", der, make_key(der, 2, c->priv, c->oid, c->pub, 0, NO_JUNK));
		refused(c, "unused bits in the public key", der, make_key(der, 1, c->priv, c->oid, c->pub, 1, NO_JUNK));
		refused(c, "short public key", der, make_key(der, 1, c->priv, c->oid, c->pub + 2, 0, NO_JUNK));
		refused(c, "a number for the curve", der, make_key(der, 1, c->priv, "020101", c->pub, 0, NO_JUNK));

		refused(c, "junk after the curve", der, make_key(der, 1, c->priv, c->oid, c->pub, 0, IN_CURVE));
		refused(c, "junk after the public key", der, make_key(der, 1, c->priv, c->oid, c->pub, 0, IN_PUBLIC_KEY));
		refused(c, "junk at the end", der, make_key(der, 1, c->priv, c->oid, c->pub, 0, AT_END));
		refused(c, "junk after the key", der, make_key(der, 1, c->priv, c->oid, c->pub, 0, AFTER_KEY));

		len = make_key(der, 1, c->priv, c->oid, c->pub, 0, NO_JUNK);
		size_t accepted = 0;
		ccec_const_cp_t cp = ccec_get_cp(c->bits);
		ccec_full_ctx_decl_cp(cp, key);
		for (size_t cut = 0; cut < len; ++cut)
			accepted += import(cp, der, cut, key) == 0;
		CC_CHECK("truncated keys refused", accepted == 0, "%zu accepted", accepted);

		/* the BIT STRING says it is one octet longer than the field it is in */
		der[len - strlen(c->pub) / 2 - 2] ^= 1;
		refused(c, "wrong length inside", der, len);
	}

	size_t want[] = { 256, 384, 521, 528 }, got[] = { 256, 384, 521, 521 };
	for (size_t i = 0; i < 4; ++i) {
		ccec_const_cp_t cp = ccec_curve_for_length_lookup(want[i], ccec_cp_192(), ccec_cp_224(), ccec_cp_256(),
		                                                 ccec_cp_384(), ccec_cp_521(), NULL);
		CC_CHECK("curve for a length", CCEC_CONST_CP_T_ZP(cp) && ccec_cp_prime_bitlen(cp) == got[i], "%zu", want[i]);
	}
	ccec_const_cp_t none = ccec_curve_for_length_lookup(128, ccec_cp_256(), ccec_cp_384(), NULL);
	CC_CHECK("no curve for 128 bits", !CCEC_CONST_CP_T_ZP(none), "found one");

	ccoid_t oid;
	size_t n;
	size_t len = make_key(der, 1, curves[0].priv, curves[0].oid, curves[0].pub, 0, AFTER_KEY);
	CC_CHECK("size and curve refused: junk after the key", ccec_der_import_priv_keytype(len, der, &oid, &n) != 0, "accepted");

	CC_TEST_MAIN_END();
}
