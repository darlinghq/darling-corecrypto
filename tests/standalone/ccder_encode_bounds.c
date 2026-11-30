/*
 * The DER encoders write backwards from der_end and must return NULL, writing nothing, when the
 * data does not fit between der and der_end. Each case is tried with every buffer length from 0 to
 * one byte more than the encoding, in a heap block of exactly that size, so AddressSanitizer reports a
 * write on either side; a refused buffer must be unchanged and a made encoding must be the one the
 * ccder_sizeof_ function predicts.
 *
 * Build and run from the repository root (on an aarch64 host add -D__arm64__ so cc_unit is 64-bit):
 *   clang -fsanitize=address,undefined -fno-sanitize-recover=all -w \
 *     -Iinclude $(sed -n '/set(corecrypto_sources/,/^)/p' CMakeLists.txt \
 *     | grep 'src/' | tr -d '\t ' | sort -u) tests/standalone/ccder_encode_bounds.c \
 *     -o /tmp/ccder_encode_bounds && /tmp/ccder_encode_bounds
 */
#include <corecrypto/ccder.h>
#include <corecrypto/ccn.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

enum encoder { INTEGER, IMPLICIT_INTEGER, TL_SHORT, TL_LONG, OID, TAG, LEN_LONG, OCTET, IMPLICIT_OCTET, RAW_OCTET, IMPLICIT_RAW_OCTET, BODY };

static const uint8_t raw_data[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

static const unsigned char oid_bytes[] = {0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22}; /* secp384r1 */

static uint8_t* encode(enum encoder e, const cc_unit* value, cc_size n, const uint8_t* der, uint8_t* der_end) {
	switch (e) {
		case INTEGER:
			return ccder_encode_integer(n, value, der, der_end);
		case IMPLICIT_INTEGER:
			return ccder_encode_implicit_integer(CCDER_CONTEXT_SPECIFIC | 1, n, value, der, der_end);
		case TL_SHORT:
			return ccder_encode_tl(CCDER_OCTET_STRING, 5, der, der_end);
		case TL_LONG:
			return ccder_encode_tl(CCDER_OCTET_STRING, 300, der, der_end);
		case OID:
			return ccder_encode_oid(oid_bytes, der, der_end);
		case TAG:
			return ccder_encode_tag(CCDER_CONTEXT_SPECIFIC | 1, der, der_end);
		case LEN_LONG:
			return ccder_encode_len(300, der, der_end);
		case OCTET:
			return ccder_encode_octet_string(n, value, der, der_end);
		case IMPLICIT_OCTET:
			return ccder_encode_implicit_octet_string(CCDER_CONTEXT_SPECIFIC | 1, n, value, der, der_end);
		case RAW_OCTET:
			return ccder_encode_raw_octet_string(sizeof raw_data, raw_data, der, der_end);
		case IMPLICIT_RAW_OCTET:
			return ccder_encode_implicit_raw_octet_string(CCDER_CONTEXT_SPECIFIC | 1, sizeof raw_data, raw_data, der, der_end);
		case BODY:
			return ccder_encode_body(sizeof raw_data, raw_data, der, der_end);
	}
	return NULL;
}

static size_t expected_size(enum encoder e, const cc_unit* value, cc_size n) {
	switch (e) {
		case INTEGER:
			return ccder_sizeof_integer(n, value);
		case IMPLICIT_INTEGER:
			return ccder_sizeof_implicit_integer(CCDER_CONTEXT_SPECIFIC | 1, n, value);
		case TL_SHORT:
			return ccder_sizeof_tag(CCDER_OCTET_STRING) + ccder_sizeof_len(5);
		case TL_LONG:
			return ccder_sizeof_tag(CCDER_OCTET_STRING) + ccder_sizeof_len(300);
		case OID:
			return ccder_sizeof_oid(oid_bytes);
		case TAG:
			return ccder_sizeof_tag(CCDER_CONTEXT_SPECIFIC | 1);
		case LEN_LONG:
			return ccder_sizeof_len(300);
		case OCTET:
			return ccder_sizeof_octet_string(n, value);
		case IMPLICIT_OCTET:
			return ccder_sizeof_implicit_octet_string(CCDER_CONTEXT_SPECIFIC | 1, n, value);
		case RAW_OCTET:
			return ccder_sizeof_raw_octet_string(sizeof raw_data);
		case IMPLICIT_RAW_OCTET:
			return ccder_sizeof_implicit_raw_octet_string(CCDER_CONTEXT_SPECIFIC | 1, sizeof raw_data);
		case BODY:
			return sizeof raw_data;
	}
	return 0;
}

static void check(const char* name, enum encoder e, const cc_unit* value, cc_size n) {
	const size_t need = expected_size(e, value, n);
	for (size_t len = 0; len <= need + 1; len++) {
		uint8_t* buf = malloc(len ? len : 1);
		memset(buf, 0xA5, len);
		uint8_t* p = encode(e, value, n, buf, buf + len);
		if (len >= need) {
			if (p != buf + len - need) {
				printf("FAIL %s: a %zu byte buffer holds the %zu byte encoding, got %p\n", name, len, need, (void*)p);
				failures++;
			}
		} else {
			bool untouched = true;
			for (size_t i = 0; i < len; i++)
				untouched = untouched && buf[i] == 0xA5;
			if (p != NULL || !untouched) {
				printf("FAIL %s: a %zu byte buffer, one for a %zu byte encoding, was not refused cleanly\n", name, len, need);
				failures++;
			}
		}
		free(buf);
	}
}

int main(void) {
	cc_unit small[4] = {0x7f}, high[4] = {~(cc_unit)0, ~(cc_unit)0, ~(cc_unit)0, (cc_unit)1 << (CCN_UNIT_BITS - 1)};
	check("integer (one unit)", INTEGER, small, 1);
	check("integer (high bit set, padded)", INTEGER, high, 4);
	check("implicit integer", IMPLICIT_INTEGER, high, 4);
	check("tag and short length", TL_SHORT, NULL, 0);
	check("tag and long length", TL_LONG, NULL, 0);
	check("oid", OID, NULL, 0);
	check("tag", TAG, NULL, 0);
	check("long length", LEN_LONG, NULL, 0);
	check("octet string", OCTET, high, 4);
	check("implicit octet string", IMPLICIT_OCTET, high, 4);
	check("raw octet string", RAW_OCTET, NULL, 0);
	check("implicit raw octet string", IMPLICIT_RAW_OCTET, NULL, 0);
	check("body", BODY, NULL, 0);
	printf("%d failure(s)\n", failures);
	return failures != 0;
}
