#include <corecrypto/ccckg2.h>
#include <corecrypto/private/ccstubs.h>

ccckg2_params_t ccckg2_params_p224_sha256_v2(void) {
	CC_STUB(NULL);
}

size_t ccckg2_sizeof_commitment(ccckg2_params_t params) {
	CC_STUB(0);
}

size_t ccckg2_sizeof_share(ccckg2_params_t params) {
	CC_STUB(0);
}

size_t ccckg2_sizeof_opening(ccckg2_params_t params) {
	CC_STUB(0);
}

size_t ccckg2_sizeof_ctx(ccckg2_params_t params) {
	CC_STUB(0);
}

ccec_const_cp_t ccckg2_ctx_cp(ccckg2_ctx_t ctx) {
	// a pointer or a transparent union, depending on CORECRYPTO_USE_TRANSPARENT_UNION
	ccec_const_cp_t none = {0};
	CC_STUB(none);
}

int ccckg2_init(ccckg2_ctx_t ctx, ccckg2_params_t params) {
	CC_STUB_ERR();
}

int ccckg2_contributor_commit(ccckg2_ctx_t ctx, size_t commitment_length, void *commitment, struct ccrng_state *rng) {
	CC_STUB_ERR();
}

int ccckg2_owner_generate_share(ccckg2_ctx_t ctx, size_t commitment_length, const void *commitment,
		size_t share_length, void *share, struct ccrng_state *rng) {
	CC_STUB_ERR();
}

int ccckg2_contributor_finish(ccckg2_ctx_t ctx, size_t share_length, const void *share,
		size_t opening_length, void *opening, ccec_pub_ctx_t ec_pub,
		size_t shared_key_length, void *shared_key, struct ccrng_state *rng) {
	CC_STUB_ERR();
}

int ccckg2_owner_finish(ccckg2_ctx_t ctx, size_t opening_length, const void *opening, ccec_full_ctx_t ec_full,
		size_t shared_key_length, void *shared_key, struct ccrng_state *rng) {
	CC_STUB_ERR();
}
