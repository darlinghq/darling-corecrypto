/*
 * MD4 against RFC 1320 (A.5), and HMAC-MD4 against its definition (RFC 2104)
 * computed with plain MD4. AddressSanitizer also checks that the initial state
 * is read only within its four words.
 *
 * Build and run from the repository root (on aarch64 Linux add -D__arm64__):
 *   clang -fsanitize=address,undefined -fno-sanitize=alignment \
 *     -fno-sanitize-recover=all -w -Iinclude \
 *     $(find src/pqc -mindepth 1 -type d -printf '-I%p ') \
 *     $(sed -n '/set(corecrypto_sources/,/^)/p' CMakeLists.txt \
 *     | grep 'src/' | tr -d '\t ' | sort -u) $(find src/pqc -name '*.c') \
 *     tests/standalone/ccmd4_vectors.c -o ccmd4_vectors && ./ccmd4_vectors
 */
#include <corecrypto/ccdigest.h>
#include <corecrypto/cchmac.h>
#include <corecrypto/ccmd4.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void check(const char* what, const unsigned char* got, const char* want)
{
	char hex[2 * CCMD4_OUTPUT_SIZE + 1];
	for (int i = 0; i < CCMD4_OUTPUT_SIZE; i++)
		sprintf(hex + 2 * i, "%02x", got[i]);
	if (strcmp(hex, want) != 0) {
		printf("FAIL %s: %s, want %s\n", what, hex, want);
		failures++;
	}
}

int main(void)
{
	static const struct { const char* text; const char* digest; } rfc1320[] = {
		{ "", "31d6cfe0d16ae931b73c59d7e0c089c0" },
		{ "a", "bde52cb31de33e46245e05fbdbd6fb24" },
		{ "abc", "a448017aaf21d8525fc10ae87aa6729d" },
		{ "message digest", "d9130a8164549fe818874806e1c7014b" },
		{ "abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9" },
		{ "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
		  "043f8582f241db351ce627e153e7f0e4" },
		{ "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
		  "e33b4ddc9c38f2199c3e7b164fcc0536" },
	};
	const struct ccdigest_info* di = &ccmd4_ltc_di;
	unsigned char out[CCMD4_OUTPUT_SIZE];

	for (unsigned i = 0; i < sizeof(rfc1320) / sizeof(rfc1320[0]); i++) {
		ccdigest(di, strlen(rfc1320[i].text), rfc1320[i].text, out);
		check(rfc1320[i].text, out, rfc1320[i].digest);
	}

	static const char key[] = "Jefe", text[] = "what do ya want for nothing?";
	unsigned char inner[CCMD4_BLOCK_SIZE + sizeof(text) - 1], outer[CCMD4_BLOCK_SIZE + CCMD4_OUTPUT_SIZE];
	char want[2 * CCMD4_OUTPUT_SIZE + 1];
	memset(inner, 0x36, CCMD4_BLOCK_SIZE);
	memset(outer, 0x5c, CCMD4_BLOCK_SIZE);
	for (unsigned i = 0; i < strlen(key); i++) {
		inner[i] ^= key[i];
		outer[i] ^= key[i];
	}
	memcpy(inner + CCMD4_BLOCK_SIZE, text, strlen(text));
	ccdigest(di, sizeof(inner), inner, outer + CCMD4_BLOCK_SIZE);
	ccdigest(di, sizeof(outer), outer, out);
	for (int i = 0; i < CCMD4_OUTPUT_SIZE; i++)
		sprintf(want + 2 * i, "%02x", out[i]);
	cchmac(di, strlen(key), key, strlen(text), text, out);
	check("HMAC-MD4", out, want);

	if (!failures)
		puts("PASS");
	return failures != 0;
}
