/*
 * The system RNG must fill every byte it reports as filled, and report a failure of getentropy.
 * This program's getentropy stands in for the system one: like it, it refuses more than 256
 * bytes a call, and it can be told to fail.
 *
 * Build and run from the repository root (on an aarch64 host add -D__arm64__ so
 * cc_unit is 64-bit). The post-quantum sources are left out, this test does not use them:
 *   clang -fsanitize=address,undefined -fno-sanitize-recover=all -w \
 *     -Iinclude $(sed -n '/set(corecrypto_sources/,/^)/p' CMakeLists.txt \
 *     | grep 'src/' | grep -vE 'cckem|ccmlkem|cckyber|ccmldsa|ccxwing' | tr -d '\t ' | sort -u) \
 *     tests/standalone/ccrng_system_errors.c -o ccrng_system_errors && ./ccrng_system_errors
 */
#include <corecrypto/ccn.h>
#include <corecrypto/ccrng.h>
#include <stdio.h>
#include <string.h>

static int calls;
static int failing_call; /* 0: none fails, -1: all fail, n: the n-th fails */
static int failures;

int getentropy(void* buf, size_t len) {
	calls++;
	if (len > 256 || failing_call == -1 || calls == failing_call)
		return -1;
	memset(buf, 0x5a, len);
	return 0;
}

static void check(int condition, const char* what, size_t size) {
	if (!condition) {
		printf("FAIL %s, size %zu\n", what, size);
		fflush(stdout);
		failures++;
	}
}

int main(void) {
	int err = 0;
	struct ccrng_state* rng = ccrng(&err);
	static const size_t sizes[] = {0, 1, 256, 257, 300, 1024};

	for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
		const size_t size = sizes[i];
		uint8_t out[1025], want[1025];

		memset(out, 0, sizeof out);
		memset(want, 0, sizeof want);
		memset(want, 0x5a, size);
		calls = 0;
		failing_call = 0;
		check(ccrng_generate(rng, size, out) == 0, "working source: error", size);
		check(!memcmp(out, want, sizeof out), "working source: wrong bytes", size);

		calls = 0;
		failing_call = -1;
		check((ccrng_generate(rng, size, out) != 0) == (size > 0), "failing source", size);

		calls = 0;
		failing_call = 2;
		check((ccrng_generate(rng, size, out) != 0) == (size > 256), "second call fails", size);
	}

	cc_unit r[ccn_nof(2112)];
	memset(r, 0, sizeof r);
	calls = 0;
	failing_call = 0;
	check(ccn_random_bits(2112, r, rng) == 0 && r[0] != 0 && r[ccn_nof(2112) - 1] != 0, "ccn_random_bits", 264);

	failing_call = -1;
	check(ccn_random_bits(2112, r, rng) != 0, "ccn_random_bits with a failing source", 264);
	uint64_t value = 1234;
	check(ccrng_uniform(rng, 10, &value) != 0 && value == 1234, "ccrng_uniform with a failing source", 8);
	failing_call = 0;
	check(ccrng_uniform(rng, 10, &value) == 0 && value < 10, "ccrng_uniform", 8);

	printf("%d failure(s)\n", failures);
	return failures != 0;
}
