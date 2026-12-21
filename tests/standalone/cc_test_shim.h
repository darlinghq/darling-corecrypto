/*
 * New helper, used so far only by ccchacha20poly1305.c: PASS/FAIL lines, a failure
 * counter and the final "OK|FAILED: n failure(s)" line with the exit status, in the
 * style the other standalone tests write by hand.
 */
#ifndef CC_TEST_SHIM_H
#define CC_TEST_SHIM_H

#include <stdio.h>
#include <string.h>

static int cc_test_failures;

#define CC_PASS(name) printf("PASS %s\n", (name))
#define CC_FAIL(name, ...) do { \
	printf("FAIL %s: ", (name)); printf(__VA_ARGS__); printf("\n"); \
	cc_test_failures++; \
} while (0)
#define CC_CHECK(name, cond, ...) do { \
	if (cond) CC_PASS(name); else CC_FAIL(name, __VA_ARGS__); \
} while (0)

#define CC_TEST_MAIN_END() do { \
	printf("%s: %d failure(s)\n", cc_test_failures ? "FAILED" : "OK", cc_test_failures); \
	return cc_test_failures != 0; \
} while (0)

#endif
