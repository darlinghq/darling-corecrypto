/* RSA signature verification over a precomputed digest (RFC 8017). The fault
 * canary is written only when the signature is valid. */
#include <corecrypto/ccrsa.h>
#include <string.h>

int ccrsa_verify_pkcs1v15_digest(ccrsa_pub_ctx_t key, const uint8_t *oid,
		size_t digest_len, const uint8_t *digest, size_t sig_len, const uint8_t *sig,
		cc_fault_canary_t fault_canary_out)
{
	bool valid = false;

	CC_FAULT_CANARY_CLEAR(fault_canary_out);
	if (ccrsa_verify_pkcs1v15(key, oid, digest_len, digest, sig_len, sig, &valid) || !valid)
		return CCERR_INVALID_SIGNATURE;

	CC_FAULT_CANARY_MEMCPY(fault_canary_out, CCRSA_PKCS1_FAULT_CANARY);
	return CCERR_VALID_SIGNATURE;
}

// RFC 8017 appendix B.2.1, XORed into out
static void mgf1_xor(const struct ccdigest_info *di, const uint8_t *seed, size_t seed_len,
		uint8_t *out, size_t out_len)
{
	uint8_t block[di->output_size];

	for (uint32_t counter = 0; out_len > 0; counter++) {
		const uint8_t c[4] = { counter >> 24, counter >> 16, counter >> 8, counter };
		ccdigest_di_decl(di, ctx);
		ccdigest_init(di, ctx);
		ccdigest_update(di, ctx, seed_len, seed);
		ccdigest_update(di, ctx, sizeof c, c);
		ccdigest_final(di, ctx, block);

		size_t n = out_len < di->output_size ? out_len : di->output_size;
		for (size_t i = 0; i < n; i++)
			*out++ ^= block[i];
		out_len -= n;
	}
}

// EMSA-PSS-VERIFY, RFC 8017 section 9.1.2. em is unmasked in place.
static bool pss_encoding_matches(const struct ccdigest_info *di, const struct ccdigest_info *mgf_di,
		const uint8_t *digest, size_t salt_len, uint8_t *em, size_t em_len, size_t em_bits)
{
	const size_t h_len = di->output_size;

	if (em_len < h_len + 2 || salt_len > em_len - h_len - 2 || em[em_len - 1] != 0xbc)
		return false;

	const size_t db_len = em_len - h_len - 1;
	const uint8_t *h = em + db_len;
	const uint8_t top_mask = 0xff >> (8 * em_len - em_bits);

	if (em[0] & ~top_mask)
		return false;
	mgf1_xor(mgf_di, h, h_len, em, db_len);
	em[0] &= top_mask;

	const size_t ps_len = db_len - salt_len - 1;
	for (size_t i = 0; i < ps_len; i++) {
		if (em[i] != 0)
			return false;
	}
	if (em[ps_len] != 0x01)
		return false;

	static const uint8_t zeros[8];
	uint8_t h_prime[h_len];
	ccdigest_di_decl(di, ctx);
	ccdigest_init(di, ctx);
	ccdigest_update(di, ctx, sizeof zeros, zeros);
	ccdigest_update(di, ctx, h_len, digest);
	ccdigest_update(di, ctx, salt_len, em + ps_len + 1);
	ccdigest_final(di, ctx, h_prime);

	return memcmp(h, h_prime, h_len) == 0;
}

int ccrsa_verify_pss_digest(ccrsa_pub_ctx_t key, const struct ccdigest_info *di,
		const struct ccdigest_info *mgf_di, size_t digest_len, const uint8_t *digest,
		size_t sig_len, const uint8_t *sig, size_t salt_len,
		cc_fault_canary_t fault_canary_out)
{
	const cc_size n = ccrsa_ctx_n(key);
	const cc_unit *modulus = ccrsa_ctx_m(key);
	const size_t mod_bits = ccn_bitlen(n, modulus);
	const size_t mod_len = (mod_bits + 7) / 8;

	CC_FAULT_CANARY_CLEAR(fault_canary_out);
	if (digest_len != di->output_size)
		return CCERR_PARAMETER;
	if (mod_bits < 9 || sig_len != mod_len)
		return CCERR_INVALID_SIGNATURE;

	// RSAVP1, section 5.2.2: the representative must be below the modulus
	cc_unit s[n], m[n];
	if (ccn_read_uint(n, s, sig_len, sig) || ccn_cmp(n, s, modulus) >= 0)
		return CCERR_INVALID_SIGNATURE;
	cczp_power(ccrsa_ctx_zm(key), m, s, ccrsa_ctx_e(key));

	// section 8.1.2: EM has emBits = modBits - 1, so it can be a byte shorter
	const size_t em_bits = mod_bits - 1;
	const size_t em_len = (em_bits + 7) / 8;
	uint8_t em[mod_len];
	ccn_write_uint(n, m, mod_len, em);
	if (em_len < mod_len && em[0] != 0)
		return CCERR_INVALID_SIGNATURE;

	if (!pss_encoding_matches(di, mgf_di, digest, salt_len, em + (mod_len - em_len), em_len, em_bits))
		return CCERR_INVALID_SIGNATURE;

	CC_FAULT_CANARY_MEMCPY(fault_canary_out, CCRSA_PSS_FAULT_CANARY);
	return CCERR_VALID_SIGNATURE;
}
