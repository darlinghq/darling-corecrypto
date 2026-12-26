#include <corecrypto/ccrc4.h>
#include <stdint.h>
#include <stdio.h>

/*
 * RC4 as publicly described: a 256 byte state permuted by the key, then a
 * keystream taken from it byte by byte. Vectors: RFC 6229.
 * The layout and size of the context are relied on by CommonCrypto.
 */
typedef uint32_t eay_RC4_INT;

typedef struct eay_rc4_key_st
{
	eay_RC4_INT x,y;
	eay_RC4_INT data[256];
} eay_RC4_KEY;

static void eay_RC4(ccrc4_ctx *skey, unsigned long len, const void *in, void *out) {
	eay_RC4_KEY *key = (eay_RC4_KEY *)skey;
	const uint8_t *source = in;
	uint8_t *destination = out;
	uint32_t i = key->x, j = key->y;

	while (len--) {
		uint32_t a, b;

		i = (i + 1) & 0xff;
		a = key->data[i];
		j = (j + a) & 0xff;
		b = key->data[j];
		key->data[i] = b;
		key->data[j] = a;
		*destination++ = *source++ ^ (uint8_t)key->data[(a + b) & 0xff];
	}
	key->x = i;
	key->y = j;
}

static void eay_RC4_set_key(ccrc4_ctx *skey, size_t keylen, const void *keydata) {
	eay_RC4_KEY *key = (eay_RC4_KEY *)skey;
	const uint8_t *bytes = keydata;
	uint32_t j = 0;

	for (uint32_t i = 0; i < 256; i++)
		key->data[i] = i;
	for (uint32_t i = 0; keylen != 0 && i < 256; i++) {
		uint32_t a = key->data[i];

		j = (j + a + bytes[i % keylen]) & 0xff;
		key->data[i] = key->data[j];
		key->data[j] = a;
	}
	key->x = 0;
	key->y = 0;
}

const struct ccrc4_info ccrc4_eay = {
    .size = sizeof(eay_RC4_KEY),
    .init = eay_RC4_set_key,
    .crypt = eay_RC4,
};

const struct ccrc4_info *ccrc4(void) {
	return &ccrc4_eay;
}

int ccrc4_test(const struct ccrc4_info *rc4, const struct ccrc4_vector *v) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return 0;
}
