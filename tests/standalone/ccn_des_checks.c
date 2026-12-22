/*
 * One-unit moduli and single-unit ccn operations against 128-bit integer
 * arithmetic, and ccdes_key_is_weak() against the property that defines weak
 * and semi-weak keys.
 */
#include <corecrypto/ccdes.h>
#include <corecrypto/ccn.h>
#include <corecrypto/ccrsa.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(ok) do { checks++; if (!(ok)) { failures++; printf("FAIL: line %d\n", __LINE__); } } while (0)

// xorshift64, so that runs repeat
static uint64_t next(void)
{
	static uint64_t x = 0x9e3779b97f4a7c15ull;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	return x;
}

static void test_one_unit_modulus(cc_unit modulus)
{
	ccrsa_pub_ctx *mem = calloc(1, ccrsa_pub_ctx_size(sizeof(cc_unit)));
	ccrsa_pub_ctx_t key = (ccrsa_pub_ctx_t)mem;
	const cc_unit e = 65537;

	ccrsa_ctx_n(key) = 1;
	ccrsa_init_pub(key, &modulus, &e);
	for (int i = 0; i < 20; i++) {
		const cc_unit base = (cc_unit)next() % modulus;
		cc_unit got = 0, want = 1, power = base;

		for (cc_unit bits = e; bits != 0; bits >>= 1) {
			if (bits & 1)
				want = (cc_unit)((cc_dunit)want * power % modulus);
			power = (cc_unit)((cc_dunit)power * power % modulus);
		}
		ccrsa_pub_crypt(key, &got, &base);
		CHECK(got == want);
	}
	free(mem);
}

static void test_ccn(void)
{
	enum { N = 4 };
	cc_unit s[N], t[N], r[N], sum[N];

	for (int i = 0; i < 100; i++) {
		const cc_unit v = (cc_unit)next();
		for (int j = 0; j < N; j++) {
			s[j] = (cc_unit)next();
			t[j] = (cc_unit)next();
			sum[j] = t[j];
		}

		cc_dunit carry = 0, add_carry = 0;
		const cc_unit mul_out = ccn_mul1(N, r, s, v);
		const cc_unit addmul_out = ccn_addmul1(N, sum, s, v);
		for (int j = 0; j < N; j++) {
			carry += (cc_dunit)s[j] * v;
			CHECK(r[j] == (cc_unit)carry);
			carry >>= CCN_UNIT_BITS;
			add_carry += (cc_dunit)s[j] * v + t[j];
			CHECK(sum[j] == (cc_unit)add_carry);
			add_carry >>= CCN_UNIT_BITS;
		}
		CHECK(mul_out == (cc_unit)carry);
		CHECK(addmul_out == (cc_unit)add_carry);

		const int below = ccn_cmp(N, s, t) < 0;
		CHECK(ccn_abs(N, r, s, t) == (cc_unit)below);
		ccn_add(N, sum, r, below ? s : t);
		CHECK(ccn_cmp(N, sum, below ? t : s) == 0);
	}

	for (size_t bit = 0; bit < N * CCN_UNIT_BITS; bit++) {
		memset(s, 0, sizeof s);
		s[bit / CCN_UNIT_BITS] = (cc_unit)1 << (bit % CCN_UNIT_BITS);
		s[N - 1] |= (cc_unit)1 << (CCN_UNIT_BITS - 1);
		CHECK(ccn_trailing_zeros(N, s) == bit);
	}
	memset(s, 0, sizeof s);
	CHECK(ccn_trailing_zeros(N, s) == N * CCN_UNIT_BITS);
}

static void test_sub1(void)
{
	enum { N = 4 };
	cc_unit s[N], r[N];

	for (int i = 0; i < 400; i++) {
		// a few zero low units make the borrow travel
		const cc_unit v = (cc_unit)next();
		for (int j = 0; j < N; j++)
			s[j] = j < i % (N + 1) ? 0 : (cc_unit)next();

		for (cc_size n = 0; n <= N; n++) {
			cc_dunit borrow = v;
			cc_unit want[N];
			for (cc_size j = 0; j < n; j++) {
				const cc_dunit t = (cc_dunit)s[j] - borrow;
				want[j] = (cc_unit)t;
				borrow = (t >> CCN_UNIT_BITS) != 0;
			}
			CHECK(ccn_sub1(n, r, s, v) == (cc_unit)borrow);
			CHECK(memcmp(r, want, n * sizeof(cc_unit)) == 0);
		}
	}
}

static void encrypt(const unsigned char *key, const unsigned char *in, unsigned char *out)
{
	const struct ccmode_ecb *ecb = ccdes_ecb_encrypt_mode();
	ccecb_ctx_decl(ecb->size, ctx);

	ecb->init(ecb, ctx, 8, key);
	ecb->ecb(ctx, 1, in, out);
}

// E_b(E_a(x)) == x for all x: a == b is a weak key, else a semi-weak pair
static int inverts(const unsigned char *a, const unsigned char *b)
{
	for (int i = 0; i < 4; i++) {
		unsigned char x[8], y[8], z[8];
		const uint64_t r = next();

		memcpy(x, &r, 8);
		encrypt(a, x, y);
		encrypt(b, y, z);
		if (memcmp(x, z, 8) != 0)
			return 0;
	}
	return 1;
}

/* The candidates repeat a two-byte pattern in each half of the key. The weak
 * and semi-weak keys are the candidates that another candidate inverts. */
static void test_des_weak_keys(void)
{
	static const unsigned char left[4] = { 0x00, 0xe0, 0x1e, 0xfe };
	static const unsigned char right[4] = { 0x00, 0xf0, 0x0e, 0xfe };
	unsigned char keys[256][8], triple[24];
	int weak = 0;

	for (int i = 0; i < 256; i++) {
		keys[i][0] = keys[i][2] = left[i >> 6];
		keys[i][1] = keys[i][3] = left[(i >> 4) & 3];
		keys[i][4] = keys[i][6] = right[(i >> 2) & 3];
		keys[i][5] = keys[i][7] = right[i & 3];
	}
	for (int i = 0; i < 256; i++) {
		unsigned char other_parity[8];
		int inverted = 0;

		for (int j = 0; j < 256 && !inverted; j++)
			inverted = inverts(keys[i], keys[j]);
		for (int b = 0; b < 8; b++)
			other_parity[b] = keys[i][b] ^ 1;
		CHECK(ccdes_key_is_weak(keys[i], 8) == inverted);
		CHECK(ccdes_key_is_weak(other_parity, 8) == inverted);
		weak += inverted;
	}
	CHECK(weak == 16);

	// any DES key of a two-key or three-key bundle counts
	for (size_t len = 16; len <= sizeof triple; len += 8) {
		for (size_t at = 0; at < len; at += 8) {
			for (size_t b = 0; b < len; b++)
				triple[b] = (unsigned char)next() | 0x40;
			CHECK(ccdes_key_is_weak(triple, len) == 0);
			memcpy(triple + at, keys[0], 8);
			CHECK(ccdes_key_is_weak(triple, len) == 1);
		}
	}
}

int main(void)
{
	static const uint64_t moduli[] = {
		3, 65537, 0x7fffffffull, 0xfffffffbull, 0x8000000000000001ull,
		0xffffffffffffffc5ull, 0x123456789abcdef1ull,
	};

	for (size_t i = 0; i < sizeof moduli / sizeof moduli[0]; i++)
		test_one_unit_modulus((cc_unit)moduli[i]);
	for (int i = 0; i < 200; i++)
		test_one_unit_modulus((cc_unit)(next() >> (next() % 62)) | 3);
	test_ccn();
	test_sub1();
	test_des_weak_keys();
	printf("%d checks, %d failures\n", checks, failures);
	return failures != 0;
}
