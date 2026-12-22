/*
 * ccder.h does not require the result pointer of ccder_decode_uint64 to be non-null.
 * With NULL it must still check the INTEGER and return the end of it.
 *
 * Build and run from the repository root (on an aarch64 host add -D__arm64__ so
 * cc_unit is 64-bit). The post-quantum sources are left out, this test does not use them:
 *   clang -fsanitize=address,undefined -fno-sanitize-recover=all -w \
 *     -Iinclude $(sed -n '/set(corecrypto_sources/,/^)/p' CMakeLists.txt \
 *     | grep 'src/' | grep -vE 'cckem|ccmlkem|cckyber|ccmldsa|ccxwing' | tr -d '\t ' | sort -u) \
 *     tests/standalone/ccder_uint64_null.c -o ccder_uint64_null && ./ccder_uint64_null
 */
#include <corecrypto/ccder.h>
#include <stdio.h>

int main(void) {
	int failures = 0;
	static const uint8_t der[] = {0x02, 0x02, 0x01, 0x02};
	static const uint8_t wide[] = {0x02, 0x09, 0x01, 0, 0, 0, 0, 0, 0, 0, 0};

	uint64_t value = 0;
	if (ccder_decode_uint64(&value, der, der + sizeof der) != der + sizeof der || value != 0x102) {
		printf("FAIL decode into a variable\n");
		failures++;
	}
	if (ccder_decode_uint64(NULL, der, der + sizeof der) != der + sizeof der) {
		printf("FAIL decode with a NULL result\n");
		failures++;
	}
	if (ccder_decode_uint64(NULL, wide, wide + sizeof wide) != NULL) {
		printf("FAIL nine-byte INTEGER accepted\n");
		failures++;
	}

	printf("%d failure(s)\n", failures);
	return failures != 0;
}
