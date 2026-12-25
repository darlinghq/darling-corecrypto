/*
 * HMAC keeps its outer state in the context at an offset that is only 4-byte
 * aligned for the SHA-2 digests. cchmac must not access it as a struct
 * ccdigest_state there (darlinghq/darling-corecrypto#27), and must still give
 * the outputs of RFC 2202 test case 2 (SHA-1) and RFC 4231 test case 2 (SHA-2).
 *
 * Build and run from the repository root (on an aarch64 host add -D__arm64__):
 *   clang -fsanitize=address,undefined -fno-sanitize-recover=all -w \
 *     -Iinclude $(find src/pqc -type d | sed 's/^/-I/') \
 *     $(sed -n '/set(corecrypto_sources/,/^)/p' CMakeLists.txt | grep 'src/' | tr -d '\t ' | sort -u) \
 *     $(find src/pqc -name '*.c') tests/standalone/cchmac_alignment.c \
 *     -o /tmp/cchmac_alignment && /tmp/cchmac_alignment
 */
#include <corecrypto/cchmac.h>
#include <corecrypto/ccsha1.h>
#include <corecrypto/ccsha2.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void check(const char* name, const struct ccdigest_info* di, const char* expected)
{
	static const char key[] = "Jefe";
	static const char data[] = "what do ya want for nothing?";
	unsigned char mac[64];
	char hex[129] = "";

	cchmac(di, strlen(key), key, strlen(data), data, mac);
	for (size_t i = 0; i < di->output_size; i++)
		sprintf(hex + 2 * i, "%02x", mac[i]);

	if (strcmp(hex, expected) != 0)
	{
		printf("FAIL: HMAC-%s gave %s\n", name, hex);
		failures++;
	}
}

int main(void)
{
	check("SHA-1", ccsha1_di(), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
	check("SHA-224", ccsha224_di(), "a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44");
	check("SHA-256", ccsha256_di(), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
	check("SHA-384", ccsha384_di(), "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e"
		"8e2240ca5e69e2c78b3239ecfab21649");
	check("SHA-512", ccsha512_di(), "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
		"9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");

	printf(failures ? "FAILED: %d failure(s)\n" : "OK\n", failures);
	return failures != 0;
}
