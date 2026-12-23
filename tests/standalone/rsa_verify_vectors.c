/*
 * ccrsa_verify_pkcs1v15_digest and ccrsa_verify_pss_digest against the NIST
 * CAVP FIPS 186-3 SigVer15 and SigVerPSS vectors and against signatures for
 * moduli of odd bit lengths (see tests/vectors/SOURCES), passed as arguments.
 */
#include <corecrypto/ccrsa.h>
#include <corecrypto/ccsha1.h>
#include <corecrypto/ccsha2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;
// cases that only some signatures allow; the odd_moduli files must reach them
static int above_modulus, leading_byte, zero_led;

static void check(int ok, const char *what, int line)
{
	checks++;
	if (!ok) {
		failures++;
		printf("FAIL: %s, line %d\n", what, line);
	}
}

// CAVP writes some values with an odd number of digits
static size_t unhex(const char *hex, unsigned char *out)
{
	size_t digits = strspn(hex, "0123456789abcdefABCDEF"), n = 0, i = 0;
	unsigned byte;

	if (digits % 2 != 0) {
		sscanf(hex, "%1x", &byte);
		out[n++] = (unsigned char)byte;
		i = 1;
	}
	for (; i < digits; i += 2) {
		sscanf(hex + i, "%2x", &byte);
		out[n++] = (unsigned char)byte;
	}
	return n;
}

static const struct ccdigest_info *digest_named(const char *name)
{
	if (strncmp(name, "SHA1", 4) == 0) return ccsha1_di();
	if (strncmp(name, "SHA224", 6) == 0) return ccsha224_di();
	if (strncmp(name, "SHA256", 6) == 0) return ccsha256_di();
	if (strncmp(name, "SHA384", 6) == 0) return ccsha384_di();
	if (strncmp(name, "SHA512", 6) == 0) return ccsha512_di();
	return NULL;
}

static ccrsa_pub_ctx *make_key(const unsigned char *n, size_t n_len,
		const unsigned char *e, size_t e_len)
{
	const cc_size units = ccn_nof_size(n_len);
	ccrsa_pub_ctx *mem = calloc(1, ccrsa_pub_ctx_size(ccn_sizeof_n(units)));
	ccrsa_pub_ctx_t key = (ccrsa_pub_ctx_t)mem;
	cc_unit modulus[units], exponent[units];

	ccn_read_uint(units, modulus, n_len, n);
	ccn_read_uint(units, exponent, e_len, e);
	ccrsa_ctx_n(key) = units;
	ccrsa_init_pub(key, modulus, exponent);
	return mem;
}

static int verify(ccrsa_pub_ctx_t key, int pss, const struct ccdigest_info *di,
		const unsigned char *digest, const unsigned char *sig, size_t sig_len,
		size_t salt_len, cc_fault_canary_t canary)
{
	if (pss)
		return ccrsa_verify_pss_digest(key, di, di, di->output_size, digest, sig_len, sig, salt_len, canary);
	return ccrsa_verify_pkcs1v15_digest(key, di->oid, di->output_size, digest, sig_len, sig, canary);
}

// m = in^exp mod n, on len bytes
static void rsa_op(ccrsa_pub_ctx_t key, unsigned char *out, const unsigned char *in, size_t len)
{
	const cc_size units = ccrsa_ctx_n(key);
	cc_unit a[units], r[units];

	ccn_read_uint(units, a, len, in);
	ccrsa_pub_crypt(key, r, a);
	ccn_write_uint(units, r, len, out);
}

/* The CAVP vectors do not isolate the structural checks of EMSA-PSS-VERIFY, so
 * open a good signature, break one field and sign again with d. */
static void test_broken_encodings(ccrsa_pub_ctx_t key, ccrsa_pub_ctx_t signer,
		const struct ccdigest_info *di, const unsigned char *digest,
		const unsigned char *sig, size_t len, size_t salt_len, int line)
{
	const size_t separator = len - di->output_size - 1 - salt_len - 1;
	const struct {
		const char *what;
		size_t at;
		unsigned char flip;
	} faults[] = {
		{ "trailer", len - 1, 0x01 },
		{ "top bit", 0, 0x80 },
		{ "padding", 1, 0x01 },
		{ "separator", separator, 0x02 },
	};
	unsigned char em[512], forged[512];
	cc_fault_canary_t canary;

	for (size_t i = 0; i < sizeof faults / sizeof faults[0]; i++) {
		rsa_op(key, em, sig, len);
		em[faults[i].at] ^= faults[i].flip;
		// the representative has to stay below the modulus to be signed
		unsigned char n[512];
		ccn_write_uint(ccrsa_ctx_n(key), ccrsa_ctx_m(key), len, n);
		if (memcmp(em, n, len) >= 0)
			continue;
		rsa_op(signer, forged, em, len);
		check(verify(key, 1, di, digest, forged, len, salt_len, canary) != 0, faults[i].what, line);
	}
}

// s + n is congruent to s, so only the range check of RSAVP1 can reject it
static void test_above_modulus(ccrsa_pub_ctx_t key, int pss, const struct ccdigest_info *di,
		const unsigned char *digest, const unsigned char *sig, size_t len, size_t salt_len, int line)
{
	unsigned char n[512], sum[512];
	unsigned carry = 0;
	cc_fault_canary_t canary;

	ccn_write_uint(ccrsa_ctx_n(key), ccrsa_ctx_m(key), len, n);
	for (size_t i = len; i-- > 0;) {
		carry += (unsigned)sig[i] + n[i];
		sum[i] = (unsigned char)carry;
		carry >>= 8;
	}
	if (carry != 0)
		return;
	above_modulus++;
	check(verify(key, pss, di, digest, sum, len, salt_len, canary) != 0, "s not below n", line);
}

// the value of s is unchanged, but the signature is no longer k octets long
static void test_lengths(ccrsa_pub_ctx_t key, int pss, const struct ccdigest_info *di,
		const unsigned char *digest, const unsigned char *sig, size_t len, size_t salt_len, int line)
{
	unsigned char longer[513], zeros[512] = { 0 };
	cc_fault_canary_t canary;

	longer[0] = 0;
	memcpy(longer + 1, sig, len);
	check(verify(key, pss, di, digest, longer, len + 1, salt_len, canary) != 0, "added leading zero", line);
	check(verify(key, pss, di, digest, zeros, len, salt_len, canary) != 0, "s = 0", line);
	if (sig[0] != 0)
		return;
	zero_led++;
	check(verify(key, pss, di, digest, sig + 1, len - 1, salt_len, canary) != 0, "stripped leading zero", line);
}

static void test_pss_limits(ccrsa_pub_ctx_t key, ccrsa_pub_ctx_t signer,
		const struct ccdigest_info *di, const unsigned char *digest,
		const unsigned char *sig, size_t len, size_t salt_len, int line)
{
	const size_t mod_bits = ccn_bitlen(ccrsa_ctx_n(key), ccrsa_ctx_m(key));
	const size_t em_len = (mod_bits + 6) / 8;
	unsigned char em[512], n[512], forged[512];
	cc_fault_canary_t canary;

	check(ccrsa_verify_pss_digest(key, di, di, di->output_size - 1, digest, len, sig,
			salt_len, canary) == CCERR_PARAMETER, "digest length", line);
	check(verify(key, 1, di, digest, sig, len, em_len - di->output_size - 1, canary) != 0,
			"salt longer than the encoding", line);

	// modBits = 1 mod 8: the octet in front of EM has to be zero
	if (mod_bits % 8 != 1)
		return;
	rsa_op(key, em, sig, len);
	em[0] = 1;
	ccn_write_uint(ccrsa_ctx_n(key), ccrsa_ctx_m(key), len, n);
	if (memcmp(em, n, len) >= 0)
		return;
	leading_byte++;
	rsa_op(signer, forged, em, len);
	check(verify(key, 1, di, digest, forged, len, salt_len, canary) != 0, "leading octet", line);
}

static void test_file(const char *path)
{
	static char line[1 << 13];
	static unsigned char n[512], e[512], d[512], msg[1024], sig[512], salt[512];
	size_t n_len = 0, e_len = 0, d_len = 0, msg_len = 0, sig_len = 0, salt_len = 0;
	const struct ccdigest_info *di = NULL;
	int number = 0, vectors = 0;
	const int pss = strstr(path, "PSS") != NULL;
	FILE *f = fopen(path, "r");

	above_modulus = leading_byte = zero_led = 0;

	if (f == NULL) {
		perror(path);
		exit(1);
	}
	while (fgets(line, sizeof line, f) != NULL) {
		number++;
		if (strncmp(line, "n = ", 4) == 0) {
			n_len = unhex(line + 4, n);
		} else if (strncmp(line, "e = ", 4) == 0) {
			e_len = unhex(line + 4, e);
		} else if (strncmp(line, "d = ", 4) == 0) {
			d_len = unhex(line + 4, d);
		} else if (strncmp(line, "SHAAlg = ", 9) == 0) {
			di = digest_named(line + 9);
		} else if (strncmp(line, "Msg = ", 6) == 0) {
			msg_len = unhex(line + 6, msg);
		} else if (strncmp(line, "S = ", 4) == 0) {
			sig_len = unhex(line + 4, sig);
		} else if (strncmp(line, "SaltVal = ", 10) == 0) {
			// an empty salt is written as 00
			salt_len = unhex(line + 10, salt);
			if (salt_len == 1 && salt[0] == 0)
				salt_len = 0;
		} else if (strncmp(line, "Result = ", 9) == 0 && di != NULL) {
			const int expect = line[9] == 'P';
			const unsigned char *want = pss ? CCRSA_PSS_FAULT_CANARY : CCRSA_PKCS1_FAULT_CANARY;
			unsigned char digest[64];
			cc_fault_canary_t canary;
			ccrsa_pub_ctx *mem = make_key(n, n_len, e, e_len);
			ccrsa_pub_ctx_t key = (ccrsa_pub_ctx_t)mem;

			ccdigest(di, msg_len, msg, digest);
			const int rc = verify(key, pss, di, digest, sig, sig_len, salt_len, canary);
			check((rc == CCERR_VALID_SIGNATURE) == expect, "verdict", number);
			check((memcmp(canary, want, sizeof canary) == 0) == expect, "canary", number);
			if (expect) {
				sig[sig_len - 1] ^= 1;
				check(verify(key, pss, di, digest, sig, sig_len, salt_len, canary) != 0, "altered signature", number);
				sig[sig_len - 1] ^= 1;
				check(verify(key, pss, di, digest, sig, sig_len - 1, salt_len, canary) != 0, "short signature", number);
				digest[0] ^= 1;
				check(verify(key, pss, di, digest, sig, sig_len, salt_len, canary) != 0, "altered digest", number);
				digest[0] ^= 1;
				test_lengths(key, pss, di, digest, sig, sig_len, salt_len, number);
				test_above_modulus(key, pss, di, digest, sig, sig_len, salt_len, number);
				if (pss) {
					ccrsa_pub_ctx *signer = make_key(n, n_len, d, d_len);
					test_broken_encodings(key, (ccrsa_pub_ctx_t)signer, di, digest, sig, sig_len, salt_len, number);
					test_pss_limits(key, (ccrsa_pub_ctx_t)signer, di, digest, sig, sig_len, salt_len, number);
					free(signer);
				}
			}
			free(mem);
			vectors++;
		}
	}
	fclose(f);
	check(vectors > 0, "vectors read", 0);
	if (strstr(path, "odd_moduli") != NULL) {
		check(above_modulus > 0, "a signature above the modulus was tried", 0);
		check(!pss || leading_byte > 0, "a set leading octet was tried", 0);
		check(zero_led > 0, "a signature starting with a zero was tried", 0);
	}
}

int main(int argc, char **argv)
{
	for (int i = 1; i < argc; i++)
		test_file(argv[i]);
	printf("%d checks, %d failures\n", checks, failures);
	return failures != 0 || checks == 0;
}
