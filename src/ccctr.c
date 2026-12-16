/* SPDX-License-Identifier: GPL-3.0-only */

#include <corecrypto/ccmode_factory.h>

int ccmode_ctr_init(const struct ccmode_ctr *mode, ccctr_ctx *context,
    size_t key_len, const void *key, const void *iv)
{
	if (!mode || !context || !key || !mode->custom || mode->ecb_block_size == 0)
		return CCERR_PARAMETER;
	struct _ccmode_ctr_key *ctx = (struct _ccmode_ctr_key *)context;
	const struct ccmode_ecb *ecb = mode->custom;
	ctx->ecb = NULL;
	ccecb_ctx *ecb_context = ctx->storage + 2 * CCMODE_CTR_BLOCK_STORAGE(ecb);
	int result = ecb->init(ecb, ecb_context, key_len, key);
	if (result != CCERR_OK) {
		cc_clear(ecb->size, ecb_context);
		return result;
	}
	ctx->ecb = ecb;
	return ccmode_ctr_setctr(mode, context, iv);
}

int ccmode_ctr_setctr(const struct ccmode_ctr *mode, ccctr_ctx *context, const void *iv)
{
	if (!mode || !context)
		return CCERR_PARAMETER;
	struct _ccmode_ctr_key *ctx = (struct _ccmode_ctr_key *)context;
	if (!ctx->ecb || ctx->ecb != mode->custom)
		return CCERR_PARAMETER;

	size_t block_size = ctx->ecb->block_size;
	if (iv)
		cc_copy(block_size, ctx->storage, iv);
	else
		cc_zero(block_size, ctx->storage);
	cc_clear(block_size, ctx->storage + CCMODE_CTR_BLOCK_STORAGE(ctx->ecb));
	ctx->pad_len = 0;
	return CCERR_OK;
}

static void advance_counter(uint8_t *counter, size_t block_size)
{
	/*
	 * CommonCrypto on macOS 26.7.3 increments the low 64 bits in big-endian
	 * order, including for AES. Carry out of that field leaves the prefix
	 * untouched. The test compares the wrap against independent ECB blocks.
	 */
	size_t prefix_size = block_size > 8 ? block_size - 8 : 0;
	for (size_t byte = block_size; byte > prefix_size; --byte) {
		if (++counter[byte - 1] != 0)
			break;
	}
}

int ccmode_ctr_crypt(ccctr_ctx *context, size_t count, const void *in, void *out)
{
	if (!context || (count != 0 && (!in || !out)))
		return CCERR_PARAMETER;
	struct _ccmode_ctr_key *ctx = (struct _ccmode_ctr_key *)context;
	const struct ccmode_ecb *ecb = ctx->ecb;
	if (!ecb)
		return CCERR_PARAMETER;

	size_t block_size = ecb->block_size;
	size_t block_storage = CCMODE_CTR_BLOCK_STORAGE(ecb);
	uint8_t *counter = (uint8_t *)ctx->storage;
	uint8_t *pad = (uint8_t *)(ctx->storage + block_storage);
	const ccecb_ctx *ecb_context = ctx->storage + 2 * block_storage;
	const uint8_t *input = in;
	uint8_t *output = out;
	while (count != 0) {
		if (ctx->pad_len == 0) {
			int result = ecb->ecb(ecb_context, 1, counter, pad);
			if (result != CCERR_OK)
				return result;
			advance_counter(counter, block_size);
			ctx->pad_len = block_size;
		}
		size_t length = count < ctx->pad_len ? count : ctx->pad_len;
		cc_xor(length, output, input, pad + block_size - ctx->pad_len);
		ctx->pad_len -= length;
		count -= length;
		input += length;
		output += length;
	}
	return CCERR_OK;
}
