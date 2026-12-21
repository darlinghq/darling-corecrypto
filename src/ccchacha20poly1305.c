/*
 * ChaCha20 and the ChaCha20-Poly1305 AEAD of RFC 8439.
 *
 * The primitives are the public-domain LibreSSL 2.8.3 sources under vendor/
 * (see vendor/libressl-2.8.3/README.md); they are included, not linked, because
 * libcorecrypto sits below libcrypto. This file is the glue: the IETF nonce
 * layout, the RFC 8439 section 2.8 construction, and the argument checks.
 *
 * Prototypes are the ones Darling's header declares; they are guesses, not
 * documented API. Return values: 0, CCERR_PARAMETER for bad arguments,
 * CCERR_INTEGRITY for a tag mismatch.
 */
#include <corecrypto/ccchacha20poly1305.h>
#include <corecrypto/cc.h>
#include <corecrypto/cc_error.h>
#include <string.h>

#include "../vendor/libressl-2.8.3/crypto/chacha/chacha-merged.c"

#define KEY_NBYTES CCCHACHA20_KEY_NBYTES
#define NONCE_NBYTES CCCHACHA20_NONCE_NBYTES
#define TAG_NBYTES CCPOLY1305_TAG_NBYTES
#define BLOCK_NBYTES 64

struct ccchacha20poly1305_info {
	size_t key_nbytes;
	size_t nonce_nbytes;
	size_t tag_nbytes;
};

static const struct ccchacha20poly1305_info chacha20poly1305_info = {
	KEY_NBYTES, NONCE_NBYTES, TAG_NBYTES,
};

/*
 * RFC 8439 section 2.3: state words 12..15 are a 32-bit block counter and the
 * 96-bit nonce. The vendored code has a 64-bit counter in words 12-13 and a
 * 64-bit nonce in 14-15, so the first nonce word is passed as the counter's
 * high half.
 */
static void chacha20_start(chacha_ctx *ctx, const uint8_t *key, const uint8_t *nonce, uint32_t counter) {
	uint8_t ctr[8] = {
		(uint8_t)counter, (uint8_t)(counter >> 8), (uint8_t)(counter >> 16), (uint8_t)(counter >> 24),
		nonce[0], nonce[1], nonce[2], nonce[3],
	};
	chacha_keysetup(ctx, key, 256);
	chacha_ivsetup(ctx, nonce + 4, ctr);
}

/*
 * Encrypts or decrypts (the same operation). in and out must be identical or disjoint: ChaCha XORs
 * forward in 64-byte chunks, so a partial overlap (out = in + k, 0 < k < nbytes) silently corrupts.
 */
static int chacha20_xor(const uint8_t *key, const uint8_t *nonce, uint32_t counter, size_t nbytes, const uint8_t *in, uint8_t *out) {
	/* chacha_encrypt_bytes takes a 32-bit length, and the block counter must not carry into the nonce. */
	if (nbytes > UINT32_MAX || ((uint64_t)nbytes + BLOCK_NBYTES - 1) / BLOCK_NBYTES > ((uint64_t)1 << 32) - counter)
		return CCERR_PARAMETER;

	chacha_ctx ctx;
	chacha20_start(&ctx, key, nonce, counter);
	chacha_encrypt_bytes(&ctx, in, out, (u32)nbytes);
	cc_clear(sizeof ctx, &ctx);
	return CCERR_OK;
}

int ccchacha20(const void *key, const void *nonce, uint32_t counter, size_t dataInLength, const void *dataIn, void *dataOut) {
	if (!key || !nonce || (dataInLength && (!dataIn || !dataOut)))
		return CCERR_PARAMETER;
	return chacha20_xor(key, nonce, counter, dataInLength, dataIn, dataOut);
}

typedef struct poly1305_context {
	size_t aligner;
	unsigned char opaque[136];
} poly1305_context;

#include "../vendor/libressl-2.8.3/crypto/poly1305/poly1305-donna.c"

_Static_assert(sizeof(poly1305_state_internal_t) <= sizeof(poly1305_context), "poly1305 state does not fit the context");

static void put_le64(uint8_t *p, uint64_t v) {
	for (int i = 0; i < 8; i++)
		p[i] = (uint8_t)(v >> (8 * i));
}

static void poly1305_pad16(poly1305_context *mac, size_t len) {
	static const uint8_t zeros[16];
	if (len % 16)
		poly1305_update(mac, zeros, 16 - len % 16);
}

/* RFC 8439 section 2.8: the tag over aad | pad | ciphertext | pad | len(aad) | len(ciphertext). */
static int aead_tag(const uint8_t *key, const uint8_t *nonce, size_t aad_nbytes, const uint8_t *aad, size_t nbytes, const uint8_t *ciphertext, uint8_t tag[TAG_NBYTES]) {
	/* The one-time Poly1305 key is the first 32 bytes of keystream block 0. */
	uint8_t block0[BLOCK_NBYTES] = {0};
	int err = chacha20_xor(key, nonce, 0, sizeof block0, block0, block0);
	if (err)
		return err;

	poly1305_context mac;
	poly1305_init(&mac, block0);
	cc_clear(sizeof block0, block0);

	poly1305_update(&mac, aad, aad_nbytes);
	poly1305_pad16(&mac, aad_nbytes);
	poly1305_update(&mac, ciphertext, nbytes);
	poly1305_pad16(&mac, nbytes);
	uint8_t lengths[16];
	put_le64(lengths, aad_nbytes);
	put_le64(lengths + 8, nbytes);
	poly1305_update(&mac, lengths, sizeof lengths);
	poly1305_finish(&mac, tag);
	cc_clear(sizeof mac, &mac);
	return CCERR_OK;
}

void *ccchacha20poly1305_info() {
	return (void *)&chacha20poly1305_info;
}

/*
 * info must be the very object ccchacha20poly1305_info() returns. That pointer identity is stricter
 * than Apple's API and deliberate: a wrong argument order then fails here instead of reading garbage.
 */
static int check_args(const void *info, const void *key, const void *nonce, size_t aad_nbytes, const void *aad, size_t nbytes, const void *in, const void *out, const void *tag) {
	if (info != &chacha20poly1305_info || !key || !nonce || !tag || (aad_nbytes && !aad) || (nbytes && (!in || !out)))
		return CCERR_PARAMETER;
	return CCERR_OK;
}

int ccchacha20poly1305_encrypt_oneshot(void *info, const void *key, const void *iv, size_t aDataLen, const void *aData, size_t dataInLength, const void *dataIn, void *dataOut, void *tagOut) {
	int err = check_args(info, key, iv, aDataLen, aData, dataInLength, dataIn, dataOut, tagOut);
	if (err)
		return err;
	/* Ciphertext first (block counter 1), then the tag over it, so in == out works. */
	err = chacha20_xor(key, iv, 1, dataInLength, dataIn, dataOut);
	if (err)
		return err;
	return aead_tag(key, iv, aDataLen, aData, dataInLength, dataOut, tagOut);
}

int ccchacha20poly1305_decrypt_oneshot(void *info, const void *key, const void *iv, size_t aDataLen, const void *aData, size_t dataInLength, const void *dataIn, void *dataOut, const void *tagIn) {
	int err = check_args(info, key, iv, aDataLen, aData, dataInLength, dataIn, dataOut, tagIn);
	if (err)
		return err;
	/*
	 * Authenticate first: no plaintext is written for a forged message. dataIn must not be modified
	 * concurrently: the tag is computed over it in one pass and the plaintext derived from it again
	 * after the compare, so a concurrently writable buffer could yield plaintext that was never
	 * authenticated. This is inherent to a non-copying one-shot (Apple's API has the same shape), so
	 * it is a precondition, as is dataIn == dataOut or disjoint buffers.
	 */
	uint8_t expected[TAG_NBYTES];
	err = aead_tag(key, iv, aDataLen, aData, dataInLength, dataIn, expected);
	if (err)
		return err;
	int mismatch = cc_cmp_safe(TAG_NBYTES, expected, tagIn);
	cc_clear(sizeof expected, expected);
	if (mismatch)
		return CCERR_INTEGRITY;
	return chacha20_xor(key, iv, 1, dataInLength, dataIn, dataOut);
}
