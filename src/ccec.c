// Clang is being weird
#define HIDE_COMPLAINT
#include <corecrypto/ccec.h>
#include <stdio.h>
#include <corecrypto/cc_debug.h>
#include <corecrypto/ccder.h>
#include <corecrypto/private/ccec_points.h>
#include <corecrypto/private/ccec_extra.h>
#include <corecrypto/private/ccn_extra.h>
#include <corecrypto/private/cczp_extra.h>

// essential reading: http://www.secg.org/sec1-v2.pdf

size_t ccec_compact_import_pub_size(size_t in_len) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

#define k_ccec_cp_t_null ((ccec_const_cp_t)((const struct cczp_prime*)(NULL)))

ccec_const_cp_t ccec_get_cp(size_t keysize) {
	switch (keysize) {
		case 192:
			return ccec_cp_192();
		case 224:
			return ccec_cp_224();
		case 256:
			return ccec_cp_256();
		case 384:
			return ccec_cp_384();
		case 521:
			return ccec_cp_521();
		default:
			break;
	}
	return k_ccec_cp_t_null;
}

void ccec_x963_export(const int fullkey, void *out, ccec_full_ctx_t key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}
int ccec_generate_key_legacy(ccec_const_cp_t cp,  struct ccrng_state *rng,
                             ccec_full_ctx_t key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

size_t ccec_rfc6637_wrap_key_size(ccec_pub_ctx_t public_key,
                                  unsigned long flags,
                                  size_t key_len) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccec_rfc6637_wrap_key(ccec_pub_ctx_t public_key,
                          void  *wrapped_key,
                          unsigned long flags,
                          uint8_t algid,
                          size_t key_len,
                          const void *key,
                          const struct ccec_rfc6637_curve *curve,
                          const struct ccec_rfc6637_wrap *wrap,
                          const uint8_t *fingerprint,
                          struct ccrng_state *rng) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
}

int ccec_rfc6637_unwrap_key(ccec_full_ctx_t private_key,
                            size_t *key_len,
                            void *key,
                            unsigned long flags,
                            uint8_t *symm_key_alg,
                            const struct ccec_rfc6637_curve *curve,
                            const struct ccec_rfc6637_unwrap *wrap,
                            const uint8_t *fingerprint,
                            size_t wrapped_key_len,
                            const void  *wrapped_key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
}

#if CCN_UNIT_SIZE == 8
	#define CC_UNIT_FORMAT_1(a) 0x00000000000000 ## a
	#define CC_UNIT_FORMAT_2(a, b)  0x000000000000 ## a ## b
	#define CC_UNIT_FORMAT_3(a, b, c) 0x0000000000 ## a ## b ## c
	#define CC_UNIT_FORMAT_4(a, b, c, d) 0x00000000 ## a ## b ## c ## d
	#define CC_UNIT_FORMAT_5(a, b, c, d, e) 0x000000 ## a ## b ## c ## d ## e
	#define CC_UNIT_FORMAT_6(a, b, c, d, e, f) 0x0000 ## a ## b ## c ## d ## e ## f
	#define CC_UNIT_FORMAT_7(a, b, c, d, e, f, g) 0x00 ## a ## b ## c ## d ## e ## f ## g
	#define CC_UNIT_FORMAT_8(a, b, c, d, e, f, g, h) 0x ## a ## b ## c ## d ## e ## f ## g ## h
#elif CCN_UNIT_SIZE == 4
	#define CC_UNIT_FORMAT_1(a) 0x000000 ## a
	#define CC_UNIT_FORMAT_2(a, b)  0x0000 ## a ## b
	#define CC_UNIT_FORMAT_3(a, b, c) 0x00 ## a ## b ## c
	#define CC_UNIT_FORMAT_4(a, b, c, d) 0x ## a ## b ## c ## d
	#define CC_UNIT_FORMAT_5(a, b, c, d, e) 0x ## b ## c ## d ## e, 0x000000 ## a
	#define CC_UNIT_FORMAT_6(a, b, c, d, e, f) 0x ## c ## d ## e ## f, 0x0000 ## a ## b
	#define CC_UNIT_FORMAT_7(a, b, c, d, e, f, g) 0x ## d ## e ## f ## g, 0x00 ## a ## b ## c,
	#define CC_UNIT_FORMAT_8(a, b, c, d, e, f, g, h) 0x ## e ## f ## g ## h, 0x ## a ## b ## c ## d
#elif CCN_UNIT_SIZE == 2
	#define CC_UNIT_FORMAT_1(a) 0x00 ## a
	#define CC_UNIT_FORMAT_2(a, b) 0x ## a ## b
	#define CC_UNIT_FORMAT_3(a, b, c) 0x ## b ## c, 0x00 ## a
	#define CC_UNIT_FORMAT_4(a, b, c, d) 0x ## c ## d, 0x ## a ## b
	#define CC_UNIT_FORMAT_5(a, b, c, d, e) 0x ## d ## e, 0x ## b ## c, 0x00 ## a
	#define CC_UNIT_FORMAT_6(a, b, c, d, e, f) 0x ## e ## f, 0x ## c ## d, 0x ## a ## b
	#define CC_UNIT_FORMAT_7(a, b, c, d, e, f, g) 0x ## f ## g, 0x ## d ## e, 0x ## b ## c 0x00 ## a
	#define CC_UNIT_FORMAT_8(a, b, c, d, e, f, g, h) 0x ## g ## h, 0x ## e ## f, 0x ## c ## d, 0x ## a ## b
#elif CCN_UNIT_SIZE == 1
	#define CC_UNIT_FORMAT_1(a) 0x ## a
	#define CC_UNIT_FORMAT_2(a, b) 0x ## b, 0x ## a
	#define CC_UNIT_FORMAT_3(a, b, c) 0x ## c, 0x ## b, 0x ## a
	#define CC_UNIT_FORMAT_4(a, b, c, d) 0x ## d, 0x ## c, 0x ## b, 0x ## a
	#define CC_UNIT_FORMAT_5(a, b, c, d, e) 0x ## e, 0x ## d, 0x ## c, 0x ## b, 0x ## a
	#define CC_UNIT_FORMAT_6(a, b, c, d, e, f) 0x ## f, 0x ## e, 0x ## d, 0x ## c, 0x ## b, 0x ## a
	#define CC_UNIT_FORMAT_7(a, b, c, d, e, f, g) 0x ## g, 0x ## f, 0x ## e, 0x ## d, 0x ## c, 0x ## b, 0x ## a
	#define CC_UNIT_FORMAT_8(a, b, c, d, e, f, g, h) 0x ## h, 0x ## g, 0x ## f, 0x ## e, 0x ## d, 0x ## c, 0x ## b, 0x ## a
#else
	#error "Invalid CCN unit size"
#endif


// everything in these arrays is little endian
// except for the order of the arguments to CC_UNIT_FORMAT_8
// the hex digit arguments to it should be in normal big-endian hex format

static const struct {
	struct cczp hdr;
	cc_unit ccn[(8 * ccn_nof(192)) + 3];
} k_ccec_cp_192 = {
	.hdr = (const struct cczp) {
		.n = ccn_nof(192),
		.options = 0,
		.mod_prime = &cczp_mod,
	},
	.ccn = {
		// modulus p {
			// full hex = fffffffffffffffffffffffffffffffeffffffffffffffff
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, fe),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
		// }
		// reciprocal of modulus p {
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 01),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 01),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 00),
			CC_UNIT_FORMAT_1(01),
		// }
		// coefficient a {
			// full hex = fffffffffffffffffffffffffffffffefffffffffffffffc
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, fc),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, fe),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
		// }
		// coefficient b {
			// full hex = 64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1
			CC_UNIT_FORMAT_8(fe, b8, de, ec, c1, 46, b9, b1),
			CC_UNIT_FORMAT_8(0f, a7, e9, ab, 72, 24, 30, 49),
			CC_UNIT_FORMAT_8(64, 21, 05, 19, e5, 9c, 80, e7),
		// }
		// x value of coordinate G {
			// full hex = 188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012
			CC_UNIT_FORMAT_8(f4, ff, 0a, fd, 82, ff, 10, 12),
			CC_UNIT_FORMAT_8(7c, bf, 20, eb, 43, a1, 88, 00),
			CC_UNIT_FORMAT_8(18, 8d, a8, 0e, b0, 30, 90, f6),
		// }
		// y value of coordinate G {
			// full hex = 07192b95ffc8da78631011ed6b24cdd573f977a11e794811
			CC_UNIT_FORMAT_8(73, f9, 77, a1, 1e, 79, 48, 11),
			CC_UNIT_FORMAT_8(63, 10, 11, ed, 6b, 24, cd, d5),
			CC_UNIT_FORMAT_8(07, 19, 2b, 95, ff, c8, da, 78),
		// }
		// order n {
			// full hex = ffffffffffffffffffffffff99def836146bc9b1b4d22831
			CC_UNIT_FORMAT_8(14, 6b, c9, b1, b4, d2, 28, 31),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, 99, de, f8, 36),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
		// }
		// reciprocal of order n {
			// full hex = 1000000000000000000000000662107c9eb94364e4b2dd7cf
			CC_UNIT_FORMAT_8(eb, 94, 36, 4e, 4b, 2d, d7, cf),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 66, 21, 07, c9),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 00),
			CC_UNIT_FORMAT_1(01),
		// }
		// cofactor h {
			// full hex = 01
			CC_UNIT_FORMAT_1(01),
		// }
	},
};

static const struct {
	struct cczp hdr;
	cc_unit ccn[(8 * ccn_nof(224)) + 3];
} k_ccec_cp_224 = {
	.hdr = (const struct cczp) {
		.n = ccn_nof(224),
		.options = 0,
		.mod_prime = &cczp_mod,
	},
	.ccn = {
		// modulus p {
			// full hex = ffffffffffffffffffffffffffffffff000000000000000000000001
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 01),
			CC_UNIT_FORMAT_8(FF, FF, FF, FF, 00, 00, 00, 00),
			CC_UNIT_FORMAT_8(FF, FF, FF, FF, FF, FF, FF, FF),
			CC_UNIT_FORMAT_4(FF, FF, FF, FF),
		// }
		// reciprocal of modulus p {
			#if CCN_UNIT_SIZE == 8
			// floor(b^(2k) / m) with b = 2^CCN_UNIT_BITS and k = units in the modulus, which
			// is what cczp_mod's Barrett step needs (HAC 14.42); n + 1 units.
			// k = 4, b = 2^64, full hex = 100000000000000000000000000000000ffffffffffffffffffffffff00000000ffffffff
			0x00000000ffffffff,
			0xffffffffffffffff,
			0x00000000ffffffff,
			0x0000000000000000,
			0x0000000100000000,
			#else
			// 2^(2 * 224) / m, exact for unit sizes that divide 224 bits
			// full hex = 0100000000000000000000000000000000ffffffffffffffffffffffff
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 00),
			CC_UNIT_FORMAT_5(01, 00, 00, 00, 00),
			// necessary because the reciprocal *must* be `n + 1` units in length
			#if CCN_UNIT_SIZE >= 5
				CC_UNIT_FORMAT_1(00),
			#endif
			#endif
		// }
		// coefficient a {
			// full hex = fffffffffffffffffffffffffffffffefffffffffffffffffffffffe
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, fe),
			CC_UNIT_FORMAT_8(ff, ff, ff, fe, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_4(ff, ff, ff, ff),
		// }
		// coefficient b {
			// full hex = b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4
			CC_UNIT_FORMAT_8(27, 0b, 39, 43, 23, 55, ff, b4),
			CC_UNIT_FORMAT_8(50, 44, b0, b7, d7, bf, d8, ba),
			CC_UNIT_FORMAT_8(0c, 04, b3, ab, f5, 41, 32, 56),
			CC_UNIT_FORMAT_4(b4, 05, 0a, 85),
		// }
		// x value of coordinate G {
			// full hex = b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21
			CC_UNIT_FORMAT_8(34, 32, 80, d6, 11, 5c, 1d, 21),
			CC_UNIT_FORMAT_8(4a, 03, c1, d3, 56, c2, 11, 22),
			CC_UNIT_FORMAT_8(6b, b4, bf, 7f, 32, 13, 90, b9),
			CC_UNIT_FORMAT_4(b7, 0e, 0c, bd),
		// }
		// y value of coordinate G {
			// full hex = bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34
			CC_UNIT_FORMAT_8(44, d5, 81, 99, 85, 00, 7e, 34),
			CC_UNIT_FORMAT_8(cd, 43, 75, a0, 5a, 07, 47, 64),
			CC_UNIT_FORMAT_8(b5, f7, 23, fb, 4c, 22, df, e6),
			CC_UNIT_FORMAT_4(bd, 37, 63, 88),
		// }
		// order n {
			// full hex = ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d
			CC_UNIT_FORMAT_8(13, dd, 29, 45, 5c, 5c, 2a, 3d),
			CC_UNIT_FORMAT_8(ff, ff, 16, a2, e0, b8, f0, 3e),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_4(ff, ff, ff, ff),
		// }
		// reciprocal of order n {
			#if CCN_UNIT_SIZE == 8
			// floor(b^(2k) / m) with b = 2^CCN_UNIT_BITS and k = units in the modulus, which
			// is what cczp_mod's Barrett step needs (HAC 14.42); n + 1 units.
			// k = 4, b = 2^64, full hex = 10000000000000000000000000000e95d1f470fc1ec22d6baa3a3d5c3d4baa4cf1822bc47
			0xd4baa4cf1822bc47,
			0xec22d6baa3a3d5c3,
			0x0000e95d1f470fc1,
			0x0000000000000000,
			0x0000000100000000,
			#else
			// 2^(2 * 224) / m, exact for unit sizes that divide 224 bits
			// full hex = 10000000000000000000000000000e95d1f470fc1ec22d6baa3a3d5c3
			CC_UNIT_FORMAT_8(ec, 22, d6, ba, a3, a3, d5, c3),
			CC_UNIT_FORMAT_8(00, 00, e9, 5d, 1f, 47, 0f, c1),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 00),
			CC_UNIT_FORMAT_5(01, 00, 00, 00, 00),
			// necessary because the reciprocal *must* be `n + 1` units in length
			#if CCN_UNIT_SIZE >= 5
				CC_UNIT_FORMAT_1(00),
			#endif
			#endif
		// }
		// cofactor h {
			// full hex = 01
			CC_UNIT_FORMAT_1(01),
		// }
	},
};

static const struct {
	struct cczp hdr;
	cc_unit ccn[(8 * ccn_nof(256)) + 3];
} k_ccec_cp_256 = {
	.hdr = (const struct cczp) {
		.n = ccn_nof(256),
		.options = 0,
		.mod_prime = &cczp_mod,
	},
	.ccn = {
		// modulus p {
			// full hex = ffffffff00000001000000000000000000000000ffffffffffffffffffffffff
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 00),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, 00, 00, 00, 01),
		// }
		// reciprocal of modulus p {
			// full hex = 0100000000fffffffffffffffefffffffefffffffeffffffff0000000000000003
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 03),
			CC_UNIT_FORMAT_8(ff, ff, ff, fe, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, fe, ff, ff, ff, fe),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, ff, ff, ff, ff),
			CC_UNIT_FORMAT_1(01),
		// }
		// coefficient a {
			// full hex = ffffffff00000001000000000000000000000000fffffffffffffffffffffffc
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, fc),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 00),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, 00, 00, 00, 01),
		// }
		// coefficient b {
			// full hex = 5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
			CC_UNIT_FORMAT_8(3b, ce, 3c, 3e, 27, d2, 60, 4b),
			CC_UNIT_FORMAT_8(65, 1d, 06, b0, cc, 53, b0, f6),
			CC_UNIT_FORMAT_8(b3, eb, bd, 55, 76, 98, 86, bc),
			CC_UNIT_FORMAT_8(5a, c6, 35, d8, aa, 3a, 93, e7),
		// }
		// x value of coordinate G {
			// full hex = 6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
			CC_UNIT_FORMAT_8(f4, a1, 39, 45, d8, 98, c2, 96),
			CC_UNIT_FORMAT_8(77, 03, 7d, 81, 2d, eb, 33, a0),
			CC_UNIT_FORMAT_8(f8, bc, e6, e5, 63, a4, 40, f2),
			CC_UNIT_FORMAT_8(6b, 17, d1, f2, e1, 2c, 42, 47),
		// }
		// y value of coordinate G {
			// full hex = 4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
			CC_UNIT_FORMAT_8(cb, b6, 40, 68, 37, bf, 51, f5),
			CC_UNIT_FORMAT_8(2b, ce, 33, 57, 6b, 31, 5e, ce),
			CC_UNIT_FORMAT_8(8e, e7, eb, 4a, 7c, 0f, 9e, 16),
			CC_UNIT_FORMAT_8(4f, e3, 42, e2, fe, 1a, 7f, 9b),
		// }
		// order n {
			// full hex = ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
			CC_UNIT_FORMAT_8(f3, b9, ca, c2, fc, 63, 25, 51),
			CC_UNIT_FORMAT_8(bc, e6, fa, ad, a7, 17, 9e, 84),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, 00, 00, 00, 00),
		// }
		// reciprocal of order n {
			// full hex = 100000000fffffffffffffffeffffffff43190552df1a6c21012ffd85eedf9bfe
			CC_UNIT_FORMAT_8(01, 2f, fd, 85, ee, df, 9b, fe),
			CC_UNIT_FORMAT_8(43, 19, 05, 52, df, 1a, 6c, 21),
			CC_UNIT_FORMAT_8(ff, ff, ff, fe, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, ff, ff, ff, ff),
			CC_UNIT_FORMAT_1(01),
		// }
		// cofactor h {
			// full hex = 01
			CC_UNIT_FORMAT_1(01),
		// }
	},
};

static const struct {
	struct cczp hdr;
	cc_unit ccn[(8 * ccn_nof(384)) + 3];
} k_ccec_cp_384 = {
	.hdr = (const struct cczp) {
		.n = ccn_nof(384),
		.options = 0,
		.mod_prime = &cczp_mod,
	},
	.ccn = {
		// modulus p {
			// full hex = fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff
			CC_UNIT_FORMAT_8(00, 00, 00, 00, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, 00, 00, 00, 00),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, fe),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
		// }
		// reciprocal of modulus p {
			// full hex = 01000000000000000000000000000000000000000000000000000000000000000100000000ffffffffffffffff00000001
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, 00, 00, 00, 01),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 01),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 00),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 00),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 00),
			CC_UNIT_FORMAT_1(01),
		// }
		// coefficient a {
			// full hex = fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc
			CC_UNIT_FORMAT_8(00, 00, 00, 00, ff, ff, ff, fc),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, 00, 00, 00, 00),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, fe),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
		// }
		// coefficient b {
			// full hex = b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef
			CC_UNIT_FORMAT_8(2a, 85, c8, ed, d3, ec, 2a, ef),
			CC_UNIT_FORMAT_8(c6, 56, 39, 8d, 8a, 2e, d1, 9d),
			CC_UNIT_FORMAT_8(03, 14, 08, 8f, 50, 13, 87, 5a),
			CC_UNIT_FORMAT_8(18, 1d, 9c, 6e, fe, 81, 41, 12),
			CC_UNIT_FORMAT_8(98, 8e, 05, 6b, e3, f8, 2d, 19),
			CC_UNIT_FORMAT_8(b3, 31, 2f, a7, e2, 3e, e7, e4),
		// }
		// x value of coordinate G {
			// full hex = aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7
			CC_UNIT_FORMAT_8(3a, 54, 5e, 38, 72, 76, 0a, b7),
			CC_UNIT_FORMAT_8(55, 02, f2, 5d, bf, 55, 29, 6c),
			CC_UNIT_FORMAT_8(59, f7, 41, e0, 82, 54, 2a, 38),
			CC_UNIT_FORMAT_8(6e, 1d, 3b, 62, 8b, a7, 9b, 98),
			CC_UNIT_FORMAT_8(8e, b1, c7, 1e, f3, 20, ad, 74),
			CC_UNIT_FORMAT_8(aa, 87, ca, 22, be, 8b, 05, 37),
		// }
		// y value of coordinate G {
			// full hex = 3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f
			CC_UNIT_FORMAT_8(7a, 43, 1d, 7c, 90, ea, 0e, 5f),
			CC_UNIT_FORMAT_8(0a, 60, b1, ce, 1d, 7e, 81, 9d),
			CC_UNIT_FORMAT_8(e9, da, 31, 13, b5, f0, b8, c0),
			CC_UNIT_FORMAT_8(f8, f4, 1d, bd, 28, 9a, 14, 7c),
			CC_UNIT_FORMAT_8(5d, 9e, 98, bf, 92, 92, dc, 29),
			CC_UNIT_FORMAT_8(36, 17, de, 4a, 96, 26, 2c, 6f),
		// }
		// order n {
			// full hex = ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
			CC_UNIT_FORMAT_8(ec, ec, 19, 6a, cc, c5, 29, 73),
			CC_UNIT_FORMAT_8(58, 1a, 0d, b2, 48, b0, a7, 7a),
			CC_UNIT_FORMAT_8(c7, 63, 4d, 81, f4, 37, 2d, df),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
		// }
		// reciprocal of order n {
			// full hex = 1000000000000000000000000000000000000000000000000389cb27e0bc8d220a7e5f24db74f58851313e695333ad68d
			CC_UNIT_FORMAT_8(13, 13, e6, 95, 33, 3a, d6, 8d),
			CC_UNIT_FORMAT_8(a7, e5, f2, 4d, b7, 4f, 58, 85),
			CC_UNIT_FORMAT_8(38, 9c, b2, 7e, 0b, c8, d2, 20),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 00),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 00),
			CC_UNIT_FORMAT_8(00, 00, 00, 00, 00, 00, 00, 00),
			CC_UNIT_FORMAT_1(01),
		// }
		// cofactor h {
			// full hex = 01
			CC_UNIT_FORMAT_1(01),
		// }
	},
};

static const struct {
	struct cczp hdr;
	cc_unit ccn[(8 * ccn_nof(521)) + 3];
} k_ccec_cp_521 = {
	.hdr = (const struct cczp) {
		.n = ccn_nof(521),
		.options = 0,
		.mod_prime = &cczp_mod,
	},
	.ccn = {
		// modulus p {
			// full hex = 01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_2(01, ff),
		// }
		// reciprocal of modulus p {
			#if CCN_UNIT_SIZE == 8
			// floor(b^(2k) / m) with b = 2^CCN_UNIT_BITS and k = units in the modulus, which
			// is what cczp_mod's Barrett step needs (HAC 14.42); n + 1 units.
			// k = 9, b = 2^64, full hex = 80000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000
			0x0000000000000000,
			0x0000400000000000,
			0x0000000000000000,
			0x0000000000000000,
			0x0000000000000000,
			0x0000000000000000,
			0x0000000000000000,
			0x0000000000000000,
			0x0000000000000000,
			0x0080000000000000,
			#elif CCN_UNIT_SIZE == 4
			// floor(b^(2k) / m) with b = 2^CCN_UNIT_BITS and k = units in the modulus, which
			// is what cczp_mod's Barrett step needs (HAC 14.42); n + 1 units.
			// k = 17, b = 2^32, full hex = 8000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000400000000000
			0x00000000,
			0x00004000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00800000,
			#else
			#error "no Barrett reciprocal for this unit size"
			#endif
		// }
		// coefficient a {
			// full hex = 01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, fc),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_2(01, ff),
		// }
		// coefficient b {
			// full hex = 0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00
			CC_UNIT_FORMAT_8(ef, 45, 1f, d4, 6b, 50, 3f, 00),
			CC_UNIT_FORMAT_8(35, 73, df, 88, 3d, 2c, 34, f1),
			CC_UNIT_FORMAT_8(16, 52, c0, bd, 3b, b1, bf, 07),
			CC_UNIT_FORMAT_8(56, 19, 39, 51, ec, 7e, 93, 7b),
			CC_UNIT_FORMAT_8(b8, b4, 89, 91, 8e, f1, 09, e1),
			CC_UNIT_FORMAT_8(a2, da, 72, 5b, 99, b3, 15, f3),
			CC_UNIT_FORMAT_8(92, 9a, 21, a0, b6, 85, 40, ee),
			CC_UNIT_FORMAT_8(95, 3e, b9, 61, 8e, 1c, 9a, 1f),
			CC_UNIT_FORMAT_2(00, 51),
		// }
		// x value of coordinate G {
			// full hex = 00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66
			CC_UNIT_FORMAT_8(f9, 7e, 7e, 31, c2, e5, bd, 66),
			CC_UNIT_FORMAT_8(33, 48, b3, c1, 85, 6a, 42, 9b),
			CC_UNIT_FORMAT_8(fe, 1d, c1, 27, a2, ff, a8, de),
			CC_UNIT_FORMAT_8(a1, 4b, 5e, 77, ef, e7, 59, 28),
			CC_UNIT_FORMAT_8(f8, 28, af, 60, 6b, 4d, 3d, ba),
			CC_UNIT_FORMAT_8(9c, 64, 81, 39, 05, 3f, b5, 21),
			CC_UNIT_FORMAT_8(9e, 3e, cb, 66, 23, 95, b4, 42),
			CC_UNIT_FORMAT_8(85, 8e, 06, b7, 04, 04, e9, cd),
			CC_UNIT_FORMAT_2(00, c6),
		// }
		// y value of coordinate G {
			// full hex = 011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650
			CC_UNIT_FORMAT_8(88, be, 94, 76, 9f, d1, 66, 50),
			CC_UNIT_FORMAT_8(35, 3c, 70, 86, a2, 72, c2, 40),
			CC_UNIT_FORMAT_8(c5, 50, b9, 01, 3f, ad, 07, 61),
			CC_UNIT_FORMAT_8(97, ee, 72, 99, 5e, f4, 26, 40),
			CC_UNIT_FORMAT_8(17, af, bd, 17, 27, 3e, 66, 2c),
			CC_UNIT_FORMAT_8(98, f5, 44, 49, 57, 9b, 44, 68),
			CC_UNIT_FORMAT_8(5c, 8a, 5f, b4, 2c, 7d, 1b, d9),
			CC_UNIT_FORMAT_8(39, 29, 6a, 78, 9a, 3b, c0, 04),
			CC_UNIT_FORMAT_2(01, 18),
		// }
		// order n {
			// full hex = 01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409
			CC_UNIT_FORMAT_8(bb, 6f, b7, 1e, 91, 38, 64, 09),
			CC_UNIT_FORMAT_8(3b, b5, c9, b8, 89, 9c, 47, ae),
			CC_UNIT_FORMAT_8(7f, cc, 01, 48, f7, 09, a5, d0),
			CC_UNIT_FORMAT_8(51, 86, 87, 83, bf, 2f, 96, 6b),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, fa),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_8(ff, ff, ff, ff, ff, ff, ff, ff),
			CC_UNIT_FORMAT_2(01, ff),
		// }
		// reciprocal of order n {
			#if CCN_UNIT_SIZE == 8
			// floor(b^(2k) / m) with b = 2^CCN_UNIT_BITS and k = units in the modulus, which
			// is what cczp_mod's Barrett step needs (HAC 14.42); n + 1 units.
			// k = 9, b = 2^64, full hex = 8000000000000000000000000000000000000000000000000000000000000000016b9e5e1f10341a65200cffadc23d968bf1128d91dd98ee14512412385bb1e6fdc408f501c8d1cd2dad1d7f46221c
			0xcd2dad1d7f46221c,
			0xe6fdc408f501c8d1,
			0xee14512412385bb1,
			0x968bf1128d91dd98,
			0x1a65200cffadc23d,
			0x00016b9e5e1f1034,
			0x0000000000000000,
			0x0000000000000000,
			0x0000000000000000,
			0x0080000000000000,
			#elif CCN_UNIT_SIZE == 4
			// floor(b^(2k) / m) with b = 2^CCN_UNIT_BITS and k = units in the modulus, which
			// is what cczp_mod's Barrett step needs (HAC 14.42); n + 1 units.
			// k = 17, b = 2^32, full hex = 8000000000000000000000000000000000000000000000000000000000000000016b9e5e1f10341a65200cffadc23d968bf1128d91dd98ee14512412385bb1e6fdc408f501c8d1
			0xf501c8d1,
			0xe6fdc408,
			0x12385bb1,
			0xee145124,
			0x8d91dd98,
			0x968bf112,
			0xffadc23d,
			0x1a65200c,
			0x5e1f1034,
			0x00016b9e,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00000000,
			0x00800000,
			#else
			#error "no Barrett reciprocal for this unit size"
			#endif
		// }
		// cofactor h {
			// full hex = 01
			CC_UNIT_FORMAT_1(01),
		// }
	},
};

CC_CONST ccec_const_cp_t ccec_cp_192() {
	// the casts are necessary to shut up some compiler warnings
	return (ccec_const_cp_t)((const struct cczp_prime*)(&k_ccec_cp_192));
};

CC_CONST ccec_const_cp_t ccec_cp_224() {
	return (ccec_const_cp_t)((const struct cczp_prime*)(&k_ccec_cp_224));
};

CC_CONST ccec_const_cp_t ccec_cp_256() {
	return (ccec_const_cp_t)((const struct cczp_prime*)(&k_ccec_cp_256));
};

CC_CONST ccec_const_cp_t ccec_cp_384() {
	return (ccec_const_cp_t)((const struct cczp_prime*)(&k_ccec_cp_384));
};

CC_CONST ccec_const_cp_t ccec_cp_521(void) {
	return (ccec_const_cp_t)((const struct cczp_prime*)(&k_ccec_cp_521));
};

int ccec_compact_generate_key(ccec_const_cp_t cp,  struct ccrng_state *rng,
                              ccec_full_ctx_t key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

void ccec_compact_export(const int fullkey, void *out, ccec_full_ctx_t key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

void ccec_compact_export_pub(void* out, ccec_pub_ctx_t key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
};

// X9.63 parts are as wide as the prime in bytes; bytes * 8 would give 528 for
// P-521, which no curve has. 0 when no supported curve fits.
static size_t ccec_x963_keysize(size_t in_len, size_t parts) {
	static const size_t sizes[] = {192, 224, 256, 384, 521};

	if (in_len < 1 || (in_len - 1) % parts != 0)
		return 0;
	for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i)
		if ((sizes[i] + 7) / 8 == (in_len - 1) / parts)
			return sizes[i];
	return 0;
}

size_t ccec_x963_import_pub_size(size_t in_len) {
	return ccec_x963_keysize(in_len, 2);
};

int ccec_keysize_is_supported(size_t keysize) {
	switch (keysize) {
		case 192:
		case 224:
		case 256:
		case 384:
		case 521:
			return 1;
		default:
			break;
	}
	return 0;
};

size_t ccec_x963_import_priv_size(size_t in_len) {
	return ccec_x963_keysize(in_len, 3);
};

int ccec_import_pub(ccec_const_cp_t cp, size_t in_len, const uint8_t* in, ccec_pub_ctx_t key) {
	if (in_len < 1) {
		#ifdef CORECRYPTO_DIAGNOSTIC_PRINTS
			printf("%s: empty public key\n", __PRETTY_FUNCTION__);
		#endif
		return -1;
	}

	if (in[0] != 0x04) {
		#ifdef CORECRYPTO_DIAGNOSTIC_PRINTS
			printf("%s: unsupported public key encoding\n", __PRETTY_FUNCTION__);
		#endif
		return -1;
	}

	const cc_size n = cczp_n(cp.zp);
	// X9.63 coordinates are as wide as the prime, not as the limbs holding it
	const size_t size = ccec_cp_prime_size(cp);

	if (in_len != (2 * size) + 1) {
		#ifdef CORECRYPTO_DIAGNOSTIC_PRINTS
			printf("%s: invalid public key size (expected %zu bytes; got %zu)\n", __PRETTY_FUNCTION__, (2 * size) + 1, in_len);
		#endif
		return -1;
	}

	ccec_ctx_cp(key) = cp;

	cc_unit* x = ccec_ctx_x(key);
	cc_unit* y = ccec_ctx_y(key);
	cc_unit* z = ccec_ctx_z(key);

	ccn_read_uint(n, x, size, in + 1);
	ccn_read_uint(n, y, size, in + 1 + size);

	ccn_zero(n, z);
	z[0] = 1;

	if (!ccec_validate_pub(key)) {
		#ifdef CORECRYPTO_DIAGNOSTIC_PRINTS
			printf("%s: public key is not a point on the curve\n", __PRETTY_FUNCTION__);
		#endif
		return -1;
	}

	return 0;
};

size_t
ccec_signature_r_s_size(ccec_full_ctx_t key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccec_verify_composite(ccec_pub_ctx_t key, size_t digest_len, const uint8_t *digest,
                          uint8_t *sig_r, uint8_t *sig_s, bool *valid) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

// True iff 0 < x < order. (ccn_is_zero is not usable here: ccn_n never returns 0.)
static bool ccec_verify_component_in_range(cc_size n, const cc_unit* x, const cc_unit* order) {
	cc_unit any = 0;
	for (cc_size i = 0; i < n; ++i)
		any |= x[i];
	return any != 0 && ccn_cmp(n, x, order) < 0;
}

// ANSI X9.62 and SEC 1 (C.5) encode the signature as a DER Ecdsa-Sig-Value.
// The decoders accept the BER forms too, so check the DER rules (ITU-T X.690)
// on what they consumed: a one-octet tag followed by a length in the fewest
// octets (10.1), and INTEGER contents that are non-empty and in the fewest
// octets with no sign bit (8.3.1, 8.3.2), since r and s are positive.
static bool ccec_verify_der_header_is_minimal(const uint8_t* tlv, const uint8_t* content, size_t len) {
	return (size_t)(content - tlv) == 1 + ccder_sizeof_len(len);
}

static bool ccec_verify_der_integer_is_canonical(const uint8_t* tlv, const uint8_t* tlv_end) {
	size_t len = 0;
	const uint8_t* const content = ccder_decode_tl(CCDER_INTEGER, &len, tlv, tlv_end);
	if (content == NULL || len == 0 || content + len != tlv_end)
		return false;
	if (!ccec_verify_der_header_is_minimal(tlv, content, len))
		return false;
	// a set top bit makes the value negative
	if (content[0] & 0x80)
		return false;
	// a leading zero octet is only allowed in front of a set top bit
	if (len > 1 && content[0] == 0 && !(content[1] & 0x80))
		return false;
	return true;
}

int ccec_verify(ccec_pub_ctx_t key, size_t digest_len, const uint8_t* digest, size_t sig_len, const uint8_t* sig, bool* valid) {
	const cc_size n = ccec_ctx_n(key);
	const ccec_const_cp_t curve = ccec_ctx_cp(key);
	const cc_unit* const order = ccec_cp_o(curve);
	const size_t log_2_n = ccn_bitlen(n, order);

	uint8_t zp_bytes[cczp_size(ccn_sizeof_n(n))];
	memset(zp_bytes, 0, sizeof zp_bytes);
	// casts necessary to shut some compiler warnings up
	cczp_t zp = (cczp_t)(struct cczp*)zp_bytes;
	CCZP_N(zp) = n;
	memcpy(CCZP_PRIME(zp), order, ccn_sizeof_n((2 * n) + 1));
	zp.zp->mod_prime = cczp_mod;

	cc_unit e[n];
	memset(e, 0, sizeof e);

	{
		// ANSI X9.62: e is the leftmost bitlen(order) bits of the digest
		size_t use_len = digest_len;
		if (8 * use_len > log_2_n)
			use_len = (log_2_n + 7) / 8;

		ccn_read_uint(n, e, use_len, digest);

		if (8 * use_len > log_2_n) {
			// excess_bits is below 8, so a single pass over the units suffices
			const size_t excess_bits = 8 * use_len - log_2_n;
			for (cc_size i = 0; i < n; ++i) {
				e[i] >>= excess_bits;
				if (i + 1 < n)
					e[i] |= e[i + 1] << (CCN_UNIT_BITS - excess_bits);
			}
		}
	}

	cc_unit r[n];
	cc_unit s[n];
	memset(r, 0, sizeof r);
	memset(s, 0, sizeof s);

	const uint8_t* const der_end = sig + sig_len;
	const uint8_t* seq_end = NULL;
	const uint8_t* const seq_start = ccder_decode_sequence_tl(&seq_end, sig, der_end);
	if (seq_start == NULL) {
		*valid = false;
		return CCERR_OK;
	}
	// Read the two components inside the SEQUENCE body, and reject a signature whose
	// DER does not decode rather than verifying with the zeroed r and s above.
	const uint8_t* const s_start = ccder_decode_uint(n, r, seq_start, seq_end);
	const uint8_t* const s_end = (s_start == NULL) ? NULL : ccder_decode_uint(n, s, s_start, seq_end);
	// The SEQUENCE must hold exactly the two INTEGERs and end exactly at the end of
	// the signature; anything else is a malformed (or malleated) signature.
	if (s_end == NULL || s_end != seq_end || seq_end != der_end) {
		*valid = false;
		return CCERR_OK;
	}

	if (!ccec_verify_der_header_is_minimal(sig, seq_start, (size_t)(seq_end - seq_start)) ||
	    !ccec_verify_der_integer_is_canonical(seq_start, s_start) ||
	    !ccec_verify_der_integer_is_canonical(s_start, s_end)) {
		*valid = false;
		return CCERR_OK;
	}

	// FIPS 186-4 6.4 / X9.62 7.4.1: both components must lie in [1, n-1]. r and s
	// are public here, so these branches do not depend on secrets.
	if (!ccec_verify_component_in_range(n, r, order) || !ccec_verify_component_in_range(n, s, order)) {
		*valid = false;
		return CCERR_OK;
	}

	cc_unit s_inv[n];
	memset(s_inv, 0, sizeof s_inv);

	if (ccn_modular_multiplicative_inverse(n, s_inv, s, order) != 0) {
		*valid = false;
		return CCERR_OK;
	}

	// double-sized so that we can use `cczp_mod` on it later
	cc_unit rx[2 * n];
	cc_unit ry[n];
	cc_unit rz[n];

	memset(rx, 0, sizeof rx);
	memset(ry, 0, sizeof ry);
	memset(rz, 0, sizeof rz);

	ccec_projective_point_container_t R = {
		.n = n,
		.x = rx,
		.y = ry,
		.z = rz,
	};

	{
		cc_unit u1[n];
		cc_unit u2[n];
		memset(u1, 0, sizeof u1);
		memset(u2, 0, sizeof u2);

		cczp_mul_mod(zp, u1, e, s_inv);
		cczp_mul_mod(zp, u2, r, s_inv);

		cc_unit u1gx[n];
		cc_unit u1gy[n];
		cc_unit u1gz[n];

		memset(u1gx, 0, sizeof u1gx);
		memset(u1gy, 0, sizeof u1gy);
		memset(u1gz, 0, sizeof u1gz);

		ccec_projective_point_container_t u1g = {
			.n = n,
			.x = u1gx,
			.y = u1gy,
			.z = u1gz,
		};

		cc_unit u2qx[n];
		cc_unit u2qy[n];
		cc_unit u2qz[n];

		memset(u2qx, 0, sizeof u2qx);
		memset(u2qy, 0, sizeof u2qy);
		memset(u2qz, 0, sizeof u2qz);

		ccec_projective_point_container_t u2q = {
			.n = n,
			.x = u2qx,
			.y = u2qy,
			.z = u2qz,
		};

		cc_unit tmp_z[n];
		memset(tmp_z, 0, sizeof tmp_z);
		tmp_z[0] = 1;

		ccec_projective_multiply(curve, u1g, (ccec_const_projective_point_container_t) {
			.n = n,
			.x = ccec_cp_x(curve),
			.y = ccec_cp_y(curve),
			.z = tmp_z,
		}, n, u1);

		ccec_projective_multiply(curve, u2q, (ccec_const_projective_point_container_t) {
			.n = n,
			.x = ccec_ctx_x(key),
			.y = ccec_ctx_y(key),
			.z = ccec_ctx_z(key),
		}, n, u2);

		ccec_projective_add_points(curve, R, ccec_projective_point_container_constify(u1g), ccec_projective_point_container_constify(u2q));
	};

	ccec_affine_point_container_from_projective_point(curve, (ccec_affine_point_container_t) {
		.n = n,
		.x = rx,
		.y = ry,
	}, ccec_projective_point_container_constify(R));

	cc_unit v[n];
	memset(v, 0, sizeof v);

	cczp_mod(zp, v, rx, NULL);

	*valid = !memcmp(v, r, sizeof v);

	return 0;
};

void ccec_export_pub(ccec_pub_ctx_t key, void* out) {
	const cc_size n = ccec_ctx_n(key);
	const cc_size total_size = ccec_export_pub_size(key);
	const cc_size int_size = (total_size - 1) / 2;

	uint8_t* data = out;

	data[0] = 0x04;

	ccn_write_uint_padded(n, ccec_ctx_x(key), int_size, data + 1);
	ccn_write_uint_padded(n, ccec_ctx_y(key), int_size, data + 1 + int_size);
};

// P-521 point arithmetic is wrong with every unit size, and P-224 arithmetic is wrong with 64-bit
// units (the 32-bit constants were already right): generated public keys are not on the curve and
// valid signatures do not verify. Refuse instead of returning an invalid key, and remove the check
// once the curve code passes known-answer tests.
static bool ccec_can_make_public_key(ccec_const_cp_t cp) {
	const size_t prime_bits = ccec_cp_prime_bitlen(cp);
	return prime_bits != 521 && !(prime_bits == 224 && CCN_UNIT_SIZE == 8);
}

// Sets the public point of the key to k * G.
static void ccec_make_public_key(ccec_const_cp_t cp, ccec_full_ctx_t key) {
	const cc_size n = ccec_cp_n(cp);

	cc_unit* x = ccec_ctx_x(key);
	cc_unit* y = ccec_ctx_y(key);
	cc_unit* z = ccec_ctx_z(key);

	ccec_projective_point_container_t result = {
		.n = n,
		.x = x,
		.y = y,
		.z = z,
	};

	ccec_projective_point_container_init_at_infinity(n, result);

	cc_unit tmpz[n];
	memset(tmpz, 0, sizeof tmpz);
	tmpz[0] = 1;
	ccec_projective_multiply(cp, result, (ccec_const_projective_point_container_t) {
		.n = n,
		.x = ccec_cp_x(cp),
		.y = ccec_cp_y(cp),
		.z = tmpz,
	}, n, ccec_ctx_k(key));

	ccec_affine_point_container_from_projective_point(cp, (ccec_affine_point_container_t) {
		.n = n,
		.x = x,
		.y = y,
	}, ccec_projective_point_container_constify(result));

	ccn_zero(n, z);
	z[0] = 1;
}

int ccec_der_import_priv(ccec_const_cp_t cp, size_t length, const uint8_t *data, ccec_full_ctx_t full_key) {
	uint64_t version = 0;
	size_t priv_size = 0, pub_size = 0;
	const uint8_t *priv_key = NULL, *pub_key = NULL;
	ccoid_t oid;

	if (ccder_decode_eckey(&version, &priv_size, &priv_key, &oid, &pub_size, &pub_key, data, data + length) != data + length)
		return -1;

	// first, because ccec_ctx_k() finds the private key from the curve
	ccec_ctx_cp(full_key) = cp;

	const cc_size n = ccec_cp_n(cp);
	cc_unit* k = ccec_ctx_k(full_key);

	// SEC 1 v2 3.2.1: the private key is in [1, order - 1]
	if (ccn_read_uint(n, k, priv_size, priv_key) != 0 || ccn_is_zero(n, k) || ccn_cmp(n, k, ccec_cp_o(cp)) >= 0)
		goto fail;

	// the public key is optional
	if (pub_key != NULL) {
		if (ccec_import_pub(cp, pub_size, pub_key, full_key) != 0)
			goto fail;
	} else {
		if (!ccec_can_make_public_key(cp))
			goto fail;
		ccec_make_public_key(cp, full_key);
	}
	return 0;

fail:
	ccn_zero(n, k);
	return -1;
}

int ccec_generate_key_fips(ccec_const_cp_t cp,  struct ccrng_state *rng,
                           ccec_full_ctx_t key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccec_sign_composite(ccec_full_ctx_t key, size_t digest_len, const uint8_t *digest,
                        uint8_t *sig_r, uint8_t *sig_s, struct ccrng_state *rng) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccec_sign(ccec_full_ctx_t key, size_t digest_len, const uint8_t *digest,
              size_t *sig_len, uint8_t *sig, struct ccrng_state *rng) {
	const ccec_const_cp_t cp = ccec_ctx_cp(key);
	const cc_size n = ccec_cp_n(cp);
	const cc_unit *const order = ccec_cp_o(cp);
	const size_t log_2_n = ccn_bitlen(n, order);

	uint8_t zp_bytes[cczp_size(ccn_sizeof_n(n))];
	memset(zp_bytes, 0, sizeof zp_bytes);
	cczp_t zp = (cczp_t)(struct cczp *)zp_bytes;
	CCZP_N(zp) = n;
	memcpy(CCZP_PRIME(zp), order, ccn_sizeof_n((2 * n) + 1));
	zp.zp->mod_prime = cczp_mod;

	cc_unit e_2n[2 * n];
	memset(e_2n, 0, sizeof e_2n);
	{
		size_t use_len = digest_len;
		if (8 * use_len > log_2_n)
			use_len = (log_2_n + 7) / 8;
		ccn_read_uint(n, e_2n, use_len, digest);
		if (8 * use_len > log_2_n) {
			const size_t excess_bits = 8 * use_len - log_2_n;
			for (cc_size i = 0; i < n; ++i) {
				e_2n[i] >>= excess_bits;
				if (i + 1 < n)
					e_2n[i] |= e_2n[i + 1] << (CCN_UNIT_BITS - excess_bits);
			}
		}
	}
	cc_unit e[n];
	cczp_mod(zp, e, e_2n, NULL);

	cc_unit k[n], k_inv[n], r[n], s[n];
	cc_unit rx[n], ry[n], rz[n], rx_2n[2 * n];
	cc_unit tmp_k[2 * n], prod[2 * n], rd[n], sum_2n[2 * n];
	bool ok = false;

	for (unsigned attempt = 0; attempt < 32 && !ok; ++attempt) {
		memset(tmp_k, 0, sizeof tmp_k);
		if (ccn_random_bits(log_2_n + 64, tmp_k, rng) != 0)
			break;
		cczp_mod(zp, k, tmp_k, NULL);
		if (ccn_is_zero(n, k))
			continue;

		cc_unit tmpz[n];
		memset(tmpz, 0, sizeof tmpz);
		tmpz[0] = 1;
		ccec_projective_point_container_t R = { .n = n, .x = rx, .y = ry, .z = rz };
		ccec_projective_multiply(cp, R, (ccec_const_projective_point_container_t) {
			.n = n, .x = ccec_cp_x(cp), .y = ccec_cp_y(cp), .z = tmpz,
		}, n, k);
		ccec_affine_point_container_from_projective_point(cp, (ccec_affine_point_container_t) {
			.n = n, .x = rx, .y = ry,
		}, ccec_projective_point_container_constify(R));

		memset(rx_2n, 0, sizeof rx_2n);
		ccn_set(n, rx_2n, rx);
		cczp_mod(zp, r, rx_2n, NULL);
		if (ccn_is_zero(n, r))
			continue;

		if (ccn_modular_multiplicative_inverse(n, k_inv, k, order) != 0)
			continue;

		ccn_mul(n, prod, r, ccec_ctx_k(key));
		cczp_mod(zp, rd, prod, NULL);

		memset(sum_2n, 0, sizeof sum_2n);
		sum_2n[n] = ccn_add(n, sum_2n, e, rd);
		cc_unit e_plus_rd[n];
		cczp_mod(zp, e_plus_rd, sum_2n, NULL);

		ccn_mul(n, prod, k_inv, e_plus_rd);
		cczp_mod(zp, s, prod, NULL);
		if (ccn_is_zero(n, s))
			continue;

		ok = true;
	}

	cc_clear(sizeof k, k);
	cc_clear(sizeof k_inv, k_inv);
	cc_clear(sizeof tmp_k, tmp_k);
	cc_clear(sizeof prod, prod);
	cc_clear(sizeof rd, rd);
	cc_clear(sizeof sum_2n, sum_2n);

	if (!ok)
		return -1;

	// The encoding is made in place from the end of the buffer: check it fits first, so that a buffer
	// that is too small is left as it was.
	const size_t body_len = ccder_sizeof_integer(n, r) + ccder_sizeof_integer(n, s);
	if (ccder_sizeof_tag(CCDER_CONSTRUCTED_SEQUENCE) + ccder_sizeof_len(body_len) + body_len > *sig_len)
		return -1;

	uint8_t *der_end = sig + *sig_len;
	uint8_t *p = ccder_encode_integer(n, s, sig, der_end);
	if (!p)
		return -1;
	p = ccder_encode_integer(n, r, sig, p);
	if (!p)
		return -1;
	p = ccder_encode_constructed_tl(CCDER_CONSTRUCTED_SEQUENCE, der_end, sig, p);
	if (!p)
		return -1;

	size_t out_len = (size_t)(der_end - p);
	if (p > sig)
		memmove(sig, p, out_len);
	*sig_len = out_len;
	return 0;
}

int ccec_der_import_priv_keytype(size_t len, const uint8_t * data, ccoid_t *oid, size_t *n) {
	uint64_t version = 0;
	size_t pub_size = 0;
	const uint8_t *priv_key = NULL, *pub_key = NULL;

	// n is the size of the private key in bytes; the oid is NULL when the key does not name its curve
	return ccder_decode_eckey(&version, n, &priv_key, oid, &pub_size, &pub_key, data, data + len) == data + len ? 0 : -1;
}

const ccec_const_cp_t ccec_curve_for_length_lookup(size_t keylen, ...) {
	va_list curves;
	ccec_const_cp_t cp;

	// The curves end with NULL. Compare bytes: callers pass 528 for a 66-byte P-521 key.
	va_start(curves, keylen);
	do {
		cp = va_arg(curves, ccec_const_cp_t);
	} while (CCEC_CONST_CP_T_ZP(cp) != NULL && ccec_cp_prime_size(cp) != (keylen + 7) / 8);
	va_end(curves);

	return cp;
}

int ccec_compact_import_pub(ccec_const_cp_t cp, size_t in_len, const uint8_t *in, ccec_pub_ctx_t key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccec_compute_key(ccec_full_ctx_t private_key, ccec_pub_ctx_t public_key,
                     size_t *computed_key_len, uint8_t *computed_key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccec_generate_key(ccec_const_cp_t cp, struct ccrng_state* rng, ccec_full_ctx_t key) {
	// The curve is recorded first so the context stays consistent when generation is refused.
	ccec_ctx_cp(key) = cp;

	if (!ccec_can_make_public_key(cp))
		return -1;

	const cc_size n = ccec_cp_n(cp);

	cc_unit* k = ccec_ctx_k(key);

	ccn_zero(n, k);

	{
		cc_unit tmp_k[2 * n];

		uint8_t tmp_zp_bytes[cczp_size(ccn_sizeof_n(n))];
		memset(tmp_zp_bytes, 0, sizeof tmp_zp_bytes);
		// casts necessary to shut some compiler warnings up
		cczp_t tmp_zp = (cczp_t)(struct cczp*)tmp_zp_bytes;

		CCZP_N(tmp_zp) = n;
		memcpy(CCZP_PRIME(tmp_zp), ccec_cp_o(cp), ccn_sizeof_n((2 * n) + 1));
		tmp_zp.zp->mod_prime = cczp_mod;

		// A private scalar must lie in [1, order - 1]. Reduction can yield 0 (with
		// negligible probability), so draw again rather than return the point at infinity.
		bool have_k = false;
		for (unsigned attempt = 0; attempt < 16 && !have_k; ++attempt) {
			memset(tmp_k, 0, sizeof tmp_k);

			// 64 bits more than the order, so the reduction below is uniform up to 2^-64 (FIPS 186-4 B.4.1)
			if (ccn_random_bits(ccn_bitlen(n, ccec_cp_o(cp)) + 64, tmp_k, rng) != 0) {
				cc_clear(sizeof tmp_k, tmp_k);
				return -1;
			}

			cczp_mod(tmp_zp, k, tmp_k, NULL);

			cc_unit any = 0;
			for (cc_size i = 0; i < n; ++i)
				any |= k[i];
			have_k = any != 0;
		}

		// the unreduced draw determines the private scalar
		cc_clear(sizeof tmp_k, tmp_k);

		if (!have_k) {
			ccn_zero(n, k);
			return -1;
		}
	}

	ccec_make_public_key(cp, key);

	return 0;
};

int ccecdh_compute_shared_secret(ccec_full_ctx_t private_key, ccec_pub_ctx_t public_key, size_t* computed_shared_secret_len, uint8_t* computed_shared_secret, struct ccrng_state* masking_rng) {
	ccec_const_cp_t pub_curve = ccec_ctx_cp(public_key);

	// SP 800-56A: both keys of an exchange use the same domain parameters.
	if (CCEC_CONST_CP_T_ZP(ccec_ctx_cp(private_key)) != CCEC_CONST_CP_T_ZP(pub_curve))
		return CCERR_PARAMETER;

	// The secret is the x coordinate at field size, leading zeros included (RFC 8422 5.10).
	const size_t secret_len = ccec_cp_prime_size(pub_curve);
	if (*computed_shared_secret_len < secret_len)
		return -1;

	const cc_size n = ccec_ctx_n(public_key);
	const cc_size size = ccn_sizeof_n(n);

	const cc_unit* k = ccec_ctx_k(private_key);

	ccec_const_projective_point_container_t pub_point = {
		.n = n,
		.x = ccec_ctx_x(public_key),
		.y = ccec_ctx_y(public_key),
		.z = ccec_ctx_z(public_key),
	};

	cc_unit product_x[n];
	cc_unit product_y[n];
	cc_unit product_z[n];

	memset(product_x, 0, sizeof product_x);
	memset(product_y, 0, sizeof product_y);
	memset(product_z, 0, sizeof product_z);

	ccec_projective_point_container_t product = {
		.n = n,
		.x = product_x,
		.y = product_y,
		.z = product_z,
	};

	ccec_projective_multiply(pub_curve, product, pub_point, n, k);

	cc_unit final_x[n];
	cc_unit final_y[n];

	memset(final_x, 0, sizeof final_x);
	memset(final_y, 0, sizeof final_y);

	ccec_affine_point_container_from_projective_point(pub_curve, (ccec_affine_point_container_t) {
		.n = n,
		.x = final_x,
		.y = final_y,
	}, ccec_projective_point_container_constify(product));

	memset(computed_shared_secret, 0, *computed_shared_secret_len);

	*computed_shared_secret_len = secret_len;

	ccn_write_uint_padded(n, final_x, secret_len, computed_shared_secret);

	return 0;
};

int ccec_get_pubkey_components(ccec_pub_ctx_t key, size_t *nbits,
                           uint8_t *x, size_t *xsize,
                           uint8_t *y, size_t *ysize) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccec_get_fullkey_components(ccec_full_ctx_t key, size_t *nbits,
                            uint8_t *x, size_t *xsize,
                            uint8_t *y, size_t *ysize,
                            uint8_t *d, size_t *dsize) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccec_make_pub(size_t nbits,
                  size_t xlength, uint8_t *x,
                  size_t ylength, uint8_t *y,
                  ccec_pub_ctx_t key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccec_make_priv(size_t nbits,
                   size_t xlength, uint8_t *x,
                   size_t ylength, uint8_t *y,
                   size_t klength, uint8_t *k,
                   ccec_full_ctx_t key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccec_x963_import_priv(ccec_const_cp_t cp, size_t in_len, const uint8_t *in, ccec_full_ctx_t key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccec_x963_import_pub(ccec_const_cp_t cp, size_t in_len, const uint8_t *in, ccec_pub_ctx_t key) {
	return ccec_import_pub(cp, in_len, in, key);
}

size_t ccec_compact_import_priv_size(size_t in_len) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return 1;
}

int ccec_compact_import_priv(ccec_const_cp_t cp, size_t in_len, const uint8_t *in, ccec_full_ctx_t key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
}
 
// Guessed
int ccec_generate_key_deterministic(ccec_const_cp_t arg0, int arg1, unsigned char *arg2, struct ccrng_state *arg3, int arg4, struct ccec_full_ctx* arg5) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
}

size_t ccec_diversify_min_entropy_len(ccec_const_cp_t cp) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
};

int ccec_diversify_priv_twin(ccec_const_cp_t cp, cc_unit* priv, size_t entropyLen, void* entropy, struct ccrng_state* masking_rng, ccec_full_ctx_t key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
};

int ccec_diversify_pub_twin(ccec_const_cp_t cp, ccec_pub_ctx_t pub, size_t entropyLen, void* entropy, struct ccrng_state* masking_rng, ccec_pub_ctx_t key) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
};

// Returns 1 for a valid key, 0 otherwise. All supported curves have cofactor 1, so
// reduced affine coordinates satisfying the curve equation are enough (SEC 1 v2 3.2.2.1).
int ccec_validate_pub(ccec_pub_ctx_t pub) {
	ccec_const_cp_t cp = ccec_ctx_cp(pub);
	const cc_size n = ccec_cp_n(cp);
	cczp_const_t zp = (cczp_const_t)cp.zp;
	const cc_unit* x = ccec_ctx_x(pub);
	const cc_unit* y = ccec_ctx_y(pub);

	// only affine points can be checked here; importing and key generation store z = 1
	if (!ccn_is_one(n, ccec_ctx_z(pub)))
		return 0;

	// the field operations below need reduced operands
	if (ccn_cmp(n, x, ccec_cp_p(cp)) >= 0 || ccn_cmp(n, y, ccec_cp_p(cp)) >= 0)
		return 0;

	cc_unit lhs[n];
	cc_unit rhs[n];

	cczp_mul_mod(zp, lhs, y, y);

	// (x^2 + a) x + b
	cczp_mul_mod(zp, rhs, x, x);
	cczp_add_mod(n, rhs, rhs, ccec_cp_a(cp), zp);
	cczp_mul_mod(zp, rhs, rhs, x);
	cczp_add_mod(n, rhs, rhs, ccec_cp_b(cp), zp);

	return ccn_cmp(n, lhs, rhs) == 0;
};

int ccec_blind(struct ccrng_state *rng_state, ccec_full_ctx_t cc_eckey_private, ccec_pub_ctx_t ccec_cryptor_eckey_public, ccec_pub_ctx_t ccec_blinded_eckey_public) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
}

int ccec_unblind(struct ccrng_state *rng_state, ccec_full_ctx_t cc_eckey_private, ccec_pub_ctx_t ccec_cryptor_eckey_public, ccec_pub_ctx_t ccec_unblinded_eckey_public) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
}

int ccec_generate_blinding_keys(ccec_const_cp_t cp, struct ccrng_state *rng_state, ccec_full_ctx_t cc_k_eckey_private, ccec_full_ctx_t cc_kinv_eckey_private) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
}

struct ccec_rfc6637_wrap
{
    int dummy;
};

struct ccec_rfc6637_unwrap
{
    int dummy;
};

struct ccec_rfc6637_curve
{
    int dummy;
};



struct ccec_rfc6637_wrap ccec_rfc6637_wrap_sha256_kek_aes128;
struct ccec_rfc6637_wrap ccec_rfc6637_wrap_sha512_kek_aes256;
struct ccec_rfc6637_unwrap ccec_rfc6637_unwrap_sha256_kek_aes128;
struct ccec_rfc6637_unwrap ccec_rfc6637_unwrap_sha512_kek_aes256;
struct ccec_rfc6637_curve ccec_rfc6637_dh_curve_p256;
struct ccec_rfc6637_curve ccec_rfc6637_dh_curve_p521;

