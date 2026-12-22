#include <corecrypto/ccrsa.h>
#include <stdio.h>
#include <stdlib.h>
#include <corecrypto/ccrsa_priv.h>
#include <corecrypto/cc_debug.h>
#include <corecrypto/ccder.h>

// Reference used is https://tools.ietf.org/html/rfc8017

// Key arithmetic keeps its numbers on the stack. 16384 bits covers the largest
// RSA size NIST SP 800-57 part 1 lists (15360) and needs only a few KiB.
#define CCRSA_MAX_MODULUS_UNITS ccn_nof(16384)

static int decode_rsa_pub_components(
	const uint8_t *der, const uint8_t *der_end,
	const uint8_t **out_mod_body, size_t *out_mod_len,
	const uint8_t **out_exp_body, size_t *out_exp_len
) {
	if (!der || !der_end || der >= der_end)
		return CCERR_PARAMETER;

	const uint8_t* body_end = NULL;
	const uint8_t* body = ccder_decode_sequence_tl(&body_end, der, der_end);
	if (body == NULL)
		return CCERR_PARAMETER;

	size_t mod_length = 0;
	const uint8_t* mod_body = ccder_decode_tl(CCDER_INTEGER, &mod_length, body, body_end);
	if (mod_body == NULL || mod_length == 0)
		return CCERR_PARAMETER;
	const uint8_t* mod_body_end = mod_body + mod_length;

	size_t exp_length = 0;
	const uint8_t* exp_body = ccder_decode_tl(CCDER_INTEGER, &exp_length, mod_body_end, body_end);
	if (exp_body == NULL || exp_length == 0 || exp_body + exp_length != body_end)
		return CCERR_PARAMETER;

	// A DER INTEGER carries a leading zero octet when the top bit is set; it does not count
	// against the capacity the caller allocated.
	while (mod_length > 0 && *mod_body == 0) {
		mod_body++;
		mod_length--;
	}
	if (mod_length == 0)
		return CCERR_PARAMETER;
	while (exp_length > 0 && *exp_body == 0) {
		exp_body++;
		exp_length--;
	}
	if (exp_length == 0)
		return CCERR_PARAMETER;

	*out_mod_body = mod_body;
	*out_mod_len = mod_length;
	*out_exp_body = exp_body;
	*out_exp_len = exp_length;
	return CCERR_OK;
}

int ccrsa_import_pub(ccrsa_pub_ctx_t key, size_t inlen, const uint8_t *der) {
	if (!der)
		return CCERR_PARAMETER;
	const uint8_t* mod_body = NULL;
	const uint8_t* exp_body = NULL;
	size_t mod_length = 0;
	size_t exp_length = 0;
	if (decode_rsa_pub_components(der, der + inlen, &mod_body, &mod_length, &exp_body, &exp_length) != CCERR_OK)
		return CCERR_PARAMETER;

	cc_size n = ccn_nof_size(mod_length);

	// The caller sizes the context and stores its capacity, in units, in ccrsa_ctx_n(key).
	// Writing more than that would run past the allocation.
	if (n > ccrsa_ctx_n(key) || n > CCRSA_MAX_MODULUS_UNITS)
		return CCERR_PARAMETER;

	cc_unit mod[n];
	cc_unit exp[n];

	memset(mod, 0, sizeof mod);
	memset(exp, 0, sizeof exp);

	if (ccn_read_uint(n, mod, mod_length, mod_body) != 0 || ccn_read_uint(n, exp, exp_length, exp_body) != 0)
		return CCERR_PARAMETER;

	ccrsa_ctx_n(key) = n;
	ccrsa_init_pub(key, mod, exp);

	return CCERR_OK;
};

cc_size ccder_decode_rsa_pub_n(const uint8_t *der, const uint8_t *der_end)
{
	const uint8_t* mod_body = NULL;
	const uint8_t* exp_body = NULL;
	size_t mod_length = 0;
	size_t exp_length = 0;
	if (decode_rsa_pub_components(der, der_end, &mod_body, &mod_length, &exp_body, &exp_length) != CCERR_OK)
		return 0;
	// 0 is the error return: callers size the key context, possibly on the stack, from this.
	const cc_size n = ccn_nof_size(mod_length);
	return n > CCRSA_MAX_MODULUS_UNITS ? 0 : n;
}

int ccrsa_pub_crypt(ccrsa_pub_ctx_t key, cc_unit* out, const cc_unit* in) {
	cc_size n = ccrsa_ctx_n(key);
	cc_size real_n = ccn_n(n, ccrsa_ctx_m(key));
	cczp_t zp = ccrsa_ctx_zm(key);
	cc_unit* exponent = ccrsa_ctx_e(key);

	cc_unit in_tmp[n];
	cc_unit out_tmp[n];

	// we don't need to zero the whole thing
	ccn_zero(n - real_n, in_tmp + real_n);
	ccn_zero(n, out_tmp);

	ccn_set(real_n, in_tmp, in);

	// c = m^e mod n
	cczp_power(zp, out_tmp, in_tmp, exponent);

	ccn_set(real_n, out, out_tmp);

	return 0;
};

int ccrsa_generate_key(unsigned long nbits, ccrsa_full_ctx_t rsa_ctx,
                       size_t e_size, const void *e, struct ccrng_state *rng)
{
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccrsa_priv_crypt(ccrsa_full_ctx_t key, cc_unit *out, const cc_unit *in)
{
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

cc_size ccder_decode_rsa_priv_n(const uint8_t *der, const uint8_t *der_end)
{
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

const uint8_t *ccder_decode_rsa_priv(const ccrsa_full_ctx_t key, const uint8_t *der, const uint8_t *der_end)
{
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

/*
 * Verify correctness of signature given. Digest is the digest of the data being signed.
 *
 * The return value is > 0 if there is an other error.
 * valid is set to false if there is an invalid signature.
 */
int ccrsa_verify_pkcs1v15(ccrsa_pub_ctx_t key, const uint8_t* oid, size_t digest_len, const uint8_t* digest, size_t sig_len, const uint8_t* sig, bool* valid) {
	*valid = false;

	cc_unit* s = NULL;
	cc_unit* m = NULL;
	uint8_t* em = NULL;
	uint8_t* em_prime = NULL;

	cc_size mod_size = ccrsa_ctx_n(key);
	cczp_t zp = ccrsa_ctx_zm(key);
	const cc_unit* modulus = cczp_prime(zp);
	const cc_unit* reciprocal = cczp_recip(zp);
	cc_unit* exponent = ccrsa_ctx_e(key);

	// mod_size is how many units are allocated for the modulus
	// mod_len is how many bytes (*bytes*, not units) are in use
	cc_size mod_used_bits = ccn_bitlen(mod_size, modulus);
	cc_size mod_len = ccn_sizeof(mod_used_bits);
	cc_size mod_byte_size = ccn_sizeof_n(mod_size);

	cc_size sig_bits = ccn_bitsof_size(sig_len);

	// number of bits in signature should equal the number of bits in modulus
	if (sig_bits != mod_used_bits) {
		#if DEBUG
			printf("%s: sig_bits (%zu) != mod_bits (%zu)\n", __PRETTY_FUNCTION__, sig_bits, mod_used_bits);
		#endif
		goto fail;
	}

	// Compute big uint representation of signature
	cc_size sig_units = ccn_nof_size(sig_len);
	cc_size sig_bytes = ccn_sizeof_n(sig_units);

	// we allocate according to the size of the modulus
	// because the `n` that will be used in the `cczp_power` function
	// is the one set in the ZP structure. we need to make sure
	// we have the same number of units allocated, 
	s = __builtin_alloca(mod_byte_size);
	memset(s, 0, mod_byte_size);
	if (ccn_read_uint(sig_units, s, sig_len, sig)) {
		#if DEBUG
			printf("%s: failed to read signature\n", __PRETTY_FUNCTION__);
		#endif
		goto fail;
	}

	// Verify that s is in the range of `0` and `modulus - 1`
	if (ccn_cmp(sig_units, s, modulus) >= 0 || ccn_bitlen(sig_units, s) == 0) {
		#if DEBUG
			printf("%s: s not in range of [0, modulus)\n", __PRETTY_FUNCTION__);
		#endif
		goto fail;
	}

	m = __builtin_alloca(mod_byte_size);
	memset(m, 0, mod_byte_size);
	// m = s^e mod n
	cczp_power(zp, m, s, exponent);

	// convert `m` into an octet stream in `em`
	em = __builtin_alloca(sig_bytes);
	memset(em, 0, sig_bytes);
	ccn_write_uint(sig_units, m, sig_bytes, em);

	// encode the digest into an EMSA-PKCS#1 v1.5 encoded message
	// to compare with `em`
	em_prime = __builtin_alloca(sig_bytes);
	memset(em_prime, 0, sig_bytes);
	if (ccrsa_emsa_pkcs1v15_encode(sig_bytes, em_prime, digest_len, digest, oid)) {
		#if DEBUG
			printf("%s: failed to encode with EMSA-PKCS#1 v1.5\n", __PRETTY_FUNCTION__);
		#endif
		goto fail;
	}

	*valid = !memcmp(em, em_prime, sig_bytes);
	if (!*valid) {
		#if DEBUG
			printf("%s: em != em_prime\n", __PRETTY_FUNCTION__);
		#endif
	}

	return 0;

fail:
	#if DEBUG
		printf("%s: failed\n", __PRETTY_FUNCTION__);
	#endif
	return 1;
}

/*
 * Take modulus and exponent and put them next to each other in the public key
 */
int ccrsa_init_pub(ccrsa_pub_ctx_t key, const cc_unit* modulus, const cc_unit* e) {
	const cc_size mod_n = ccrsa_ctx_n(key);
	cczp_t zp = ccrsa_ctx_zm(key);

	if (mod_n > CCRSA_MAX_MODULUS_UNITS)
		return CCERR_PARAMETER;

	// copy the modulus
	memcpy(ccrsa_ctx_m(key), modulus, ccn_sizeof_n(mod_n));

	// copy the exponent
	memcpy(ccrsa_ctx_e(key), e, ccn_sizeof_n(mod_n));

	// initialize the ZP structure
	// this will attach an implementation of `mod_prime` to the ZP structure
	// and also calculate the reciprocal of the modulus and place it in the ZP structure
	cczp_init(zp);

	return CCERR_OK;
}

int
ccrsa_generate_fips186_key(unsigned long nbits, ccrsa_full_ctx_t fk,
                           size_t e_size, const void *eBytes,
                           struct ccrng_state *rng1, struct ccrng_state *rng2)
{
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccrsa_export_pub(const ccrsa_pub_ctx_t key, size_t out_len, uint8_t *out)
{
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

cc_size ccder_decode_rsa_pub_x509_n(const uint8_t *der, const uint8_t *der_end) {
	const uint8_t* body_end = NULL;
	const uint8_t* body = ccder_decode_sequence_tl(&body_end, der, der_end);
	if (body == NULL)
		return 0;

	size_t mod_length = 0;
	const uint8_t* mod_body = ccder_decode_tl(CCDER_INTEGER, &mod_length, body, body_end);
	if (mod_body == NULL)
		return 0;

	// The limit is on the number, without the zero octet DER puts before a set top bit.
	size_t significant = mod_length;
	for (size_t i = 0; i < mod_length && mod_body[i] == 0; i++)
		significant--;
	const cc_size n = ccn_nof_size(significant);
	return n > CCRSA_MAX_MODULUS_UNITS ? 0 : n;
};

size_t ccder_encode_rsa_priv_size(const ccrsa_full_ctx_t key)
{
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

uint8_t *ccder_encode_rsa_priv(const ccrsa_full_ctx_t key, const uint8_t *der, uint8_t *der_end)
{
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

size_t ccder_encode_rsa_pub_size(const ccrsa_pub_ctx_t key)
{
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int
ccrsa_make_fips186_key(unsigned long nbits,
                       const cc_size e_n, const cc_unit *e,
                       const cc_size xp1Len, const cc_unit *xp1, const cc_size xp2Len, const cc_unit *xp2,
                       const cc_size xpLen, const cc_unit *xp,
                       const cc_size xq1Len, const cc_unit *xq1, const cc_size xq2Len, const cc_unit *xq2,
                       const cc_size xqLen, const cc_unit *xq,
                       ccrsa_full_ctx_t fk,
                       cc_size *np, cc_unit *r_p,
                       cc_size *nq, cc_unit *r_q,
                       cc_size *nm, cc_unit *r_m,
                       cc_size *nd, cc_unit *r_d)
{
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccrsa_get_pubkey_components(const ccrsa_pub_ctx_t pubkey, uint8_t *modulus, size_t *modulusLength, uint8_t *exponent, size_t *exponentLength)
{
	*modulusLength = *exponentLength = ccn_sizeof_n(ccrsa_ctx_n(pubkey));
	memcpy(modulus, ccrsa_ctx_m(pubkey), *modulusLength);
	memcpy(exponent, ccrsa_ctx_e(pubkey), *exponentLength);
	return 0;
}

int ccrsa_get_fullkey_components(const ccrsa_full_ctx_t key, uint8_t *modulus, size_t *modulusLength, uint8_t *exponent, size_t *exponentLength,
                                 uint8_t *p, size_t *pLength, uint8_t *q, size_t *qLength)
{
	ccrsa_pub_ctx_t pub = ccrsa_ctx_public(key);
	ccrsa_priv_ctx_t priv = ccrsa_ctx_private(key);
	*modulusLength = *exponentLength = ccn_sizeof_n(ccrsa_ctx_n(pub));
	*pLength = *qLength = ccn_sizeof_n(priv.zp.zp->n);
	memcpy(modulus, ccrsa_ctx_m(pub), *modulusLength);
	memcpy(exponent, ccrsa_ctx_e(pub), *exponentLength);
	memcpy(p, ccrsa_ctx_private_zp(key).prime->ccn, *pLength);
	memcpy(q, ccrsa_ctx_private_zq(key).prime->ccn, *qLength);
	return 0;
}

int ccrsa_sign_pkcs1v15(ccrsa_full_ctx_t key, const uint8_t *oid,
                        size_t digest_len, const uint8_t *digest,
                        size_t *sig_len, uint8_t *sig)
{
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

int ccrsa_make_priv(ccrsa_full_ctx_t key, size_t expLen, const void* exp, size_t pLen, const void* p, size_t qLen, const void* q) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
};

int ccrsa_make_pub(ccrsa_pub_ctx_t key, size_t expLen, const void* exp, size_t modLen, const void* mod) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
};

int ccrsa_sign_pss(ccrsa_full_ctx_t key, const struct ccdigest_info* di1, const struct ccdigest_info* di2, size_t saltLen, struct ccrng_state* rng, size_t hashLen, const void* hash, size_t* signedDataLen, void* signedData) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
};

int ccrsa_verify_pss(ccrsa_pub_ctx_t key, const struct ccdigest_info* di1, const struct ccdigest_info* di2, size_t hashLen, const void* hash, size_t signedDataLen, const void* signedData, size_t saltLen, bool* valid) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
};

cczp_const_t ccrsa_ctx_private_zp(const ccrsa_full_ctx_t full_ctx) {
	return (cczp_const_t)CCRSA_PRIV_CTX_T_ZP(full_ctx);
}
