#ifndef _CORECRYPTO_CCCKG2_H_
#define _CORECRYPTO_CCCKG2_H_

#include <corecrypto/cc.h>
#include <corecrypto/ccec.h>
#include <corecrypto/ccrng.h>

/* Collaborative key generation, version 2. The protocol has no public
 * specification: these are the interfaces CommonCrypto calls, and every
 * operation fails. */
typedef struct ccckg2_ctx *ccckg2_ctx_t;
typedef const struct ccckg2_params *ccckg2_params_t;

ccckg2_params_t ccckg2_params_p224_sha256_v2(void);

size_t ccckg2_sizeof_commitment(ccckg2_params_t params);
size_t ccckg2_sizeof_share(ccckg2_params_t params);
size_t ccckg2_sizeof_opening(ccckg2_params_t params);
size_t ccckg2_sizeof_ctx(ccckg2_params_t params);
ccec_const_cp_t ccckg2_ctx_cp(ccckg2_ctx_t ctx);

int ccckg2_init(ccckg2_ctx_t ctx, ccckg2_params_t params);
int ccckg2_contributor_commit(ccckg2_ctx_t ctx, size_t commitment_length, void *commitment, struct ccrng_state *rng);
int ccckg2_owner_generate_share(ccckg2_ctx_t ctx, size_t commitment_length, const void *commitment,
		size_t share_length, void *share, struct ccrng_state *rng);
int ccckg2_contributor_finish(ccckg2_ctx_t ctx, size_t share_length, const void *share,
		size_t opening_length, void *opening, ccec_pub_ctx_t ec_pub,
		size_t shared_key_length, void *shared_key, struct ccrng_state *rng);
int ccckg2_owner_finish(ccckg2_ctx_t ctx, size_t opening_length, const void *opening, ccec_full_ctx_t ec_full,
		size_t shared_key_length, void *shared_key, struct ccrng_state *rng);

#endif /* _CORECRYPTO_CCCKG2_H_ */
