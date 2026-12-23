/* SHA3-224/256/384/512 (FIPS 202) as ccdigest_info objects */
#include <corecrypto/ccsha3.h>
#include <corecrypto/cc_priv.h>
#include <string.h>

#include "pqc/common/fips202.h"

#define CCSHA3_LANES (CCSHA3_STATE_SIZE / sizeof(uint64_t))

static const uint64_t ccsha3_initial_state[CCSHA3_LANES];

// The state is copied in and out because an HMAC context keeps it unaligned
static void ccsha3_absorb(ccdigest_state_t state, size_t rate, size_t nblocks, const void *data)
{
	const uint8_t *in = (const uint8_t *)data;
	uint64_t lanes[CCSHA3_LANES];

	memcpy(lanes, ccdigest_u8(state), sizeof lanes);
	for (; nblocks > 0; nblocks--, in += rate) {
		for (size_t i = 0; i < rate; i++)
			lanes[i / 8] ^= (uint64_t)in[i] << (8 * (i % 8));
		KeccakF1600_StatePermute(lanes);
	}
	memcpy(ccdigest_u8(state), lanes, sizeof lanes);
}

static void ccsha3_final(const struct ccdigest_info *di, ccdigest_ctx_t ctx, unsigned char *digest)
{
	size_t used = ccdigest_num(di, ctx);
	uint8_t *block = ccdigest_data(di, ctx);

	// FIPS 202 sections 5.1 and 6.1: the SHA-3 suffix 01, then pad10*1
	memset(block + used, 0, di->block_size - used);
	block[used] = 0x06;
	block[di->block_size - 1] |= 0x80;
	di->compress(ccdigest_state(di, ctx), 1, block);

	const uint8_t *state = (const uint8_t *)ccdigest_state_u8(di, ctx);
	for (size_t i = 0; i < di->output_size; i++) {
		uint64_t lane;
		memcpy(&lane, state + (i & ~(size_t)7), sizeof lane);
		digest[i] = (uint8_t)(lane >> (8 * (i % 8)));
	}
}

#define CCSHA3_DEFINE(bits)                                                                 \
	static void ccsha3_##bits##_compress(ccdigest_state_t state, size_t nblocks,        \
			const void *data)                                                    \
	{                                                                                    \
		ccsha3_absorb(state, CCSHA3_##bits##_BLOCK_SIZE, nblocks, data);             \
	}                                                                                    \
                                                                                             \
	static const struct ccdigest_info ccsha3_##bits##_info = {                          \
		.output_size = CCSHA3_##bits##_OUTPUT_SIZE,                                  \
		.state_size = CCSHA3_STATE_SIZE,                                             \
		.block_size = CCSHA3_##bits##_BLOCK_SIZE,                                    \
		.oid_size = 11,                                                              \
		.oid = CC_DIGEST_OID_SHA3_##bits,                                            \
		.initial_state = ccsha3_initial_state,                                       \
		.compress = ccsha3_##bits##_compress,                                        \
		.final = ccsha3_final,                                                       \
	};                                                                                   \
                                                                                             \
	const struct ccdigest_info *ccsha3_##bits##_di(void)                                \
	{                                                                                    \
		return &ccsha3_##bits##_info;                                                \
	}

CCSHA3_DEFINE(224)
CCSHA3_DEFINE(256)
CCSHA3_DEFINE(384)
CCSHA3_DEFINE(512)
