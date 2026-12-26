/*
 * SHA-3 (FIPS 202) through the ccdigest and cchmac interfaces, against the
 * NIST CAVP vectors in tests/vectors/cavp (see tests/vectors/SOURCES).
 *
 * ctest passes the .rsp files as arguments.
 */
#include <corecrypto/cchmac.h>
#include <corecrypto/ccdigest_priv.h>
#include <corecrypto/ccsha3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

static void check(int ok, const char *what, int bits, size_t n)
{
	checks++;
	if (!ok) {
		failures++;
		printf("FAIL: %s SHA3-%d n=%zu\n", what, bits, n);
	}
}

static const struct ccdigest_info *digest_for(int bits)
{
	switch (bits) {
	case 224: return ccsha3_224_di();
	case 256: return ccsha3_256_di();
	case 384: return ccsha3_384_di();
	case 512: return ccsha3_512_di();
	}
	return NULL;
}

static size_t unhex(const char *hex, unsigned char *out)
{
	size_t n = 0;
	unsigned byte;
	for (; sscanf(hex + 2 * n, "%2x", &byte) == 1; n++)
		out[n] = (unsigned char)byte;
	return n;
}

static void test_message(int bits, const unsigned char *msg, size_t len, const unsigned char *md)
{
	const struct ccdigest_info *di = digest_for(bits);
	const size_t chunks[] = { 1, 7, di->block_size - 1, di->block_size, di->block_size + 1 };
	unsigned char out[64];

	ccdigest(di, len, msg, out);
	check(memcmp(out, md, di->output_size) == 0, "one-shot", bits, len);

	for (size_t c = 0; c < sizeof chunks / sizeof chunks[0]; c++) {
		ccdigest_di_decl(di, ctx);
		ccdigest_init(di, ctx);
		for (size_t done = 0; done < len; done += chunks[c])
			ccdigest_update(di, ctx, len - done < chunks[c] ? len - done : chunks[c], msg + done);
		ccdigest_final(di, ctx, out);
		check(memcmp(out, md, di->output_size) == 0, "split updates", bits, len);
	}
}

static void test_file(const char *path)
{
	static char line[1 << 16];
	static unsigned char msg[1 << 15];
	unsigned char md[64];
	size_t len = 0;
	int bits = 0, vectors = 0;
	FILE *f = fopen(path, "r");

	if (f == NULL) {
		perror(path);
		exit(1);
	}
	while (fgets(line, sizeof line, f) != NULL) {
		if (sscanf(line, "[L = %d]", &bits) == 1)
			continue;
		if (strncmp(line, "Len = ", 6) == 0) {
			len = strtoul(line + 6, NULL, 10) / 8;
		} else if (strncmp(line, "Msg = ", 6) == 0) {
			unhex(line + 6, msg);
		} else if (strncmp(line, "MD = ", 5) == 0 && digest_for(bits) != NULL) {
			unhex(line + 5, md);
			test_message(bits, msg, len, md);
			vectors++;
		}
	}
	fclose(f);
	check(vectors > 0, "vectors read", bits, 0);
}

/* HMAC-SHA3 of "Hi There" under a key of key_len 0x0b bytes: the RFC 4231 case 1
 * inputs plus keys of one block and one byte more. Values from Python's hmac. */
static const struct {
	int bits;
	size_t key_len;
	const char *mac;
} hmac_vectors[] = {
	{ 224, 20,
	  "3b16546bbc7be2706a031dcafd56373d9884367641d8c59af3c860f7" },
	{ 224, 144,
	  "5b33b1ba7a853e8eb684015c77407b2a337d091348e48d386139b90e" },
	{ 224, 145,
	  "6bf581287ec48d4392faa66d516334b9483a783ca22d55aa579766ea" },
	{ 256, 20,
	  "ba85192310dffa96e2a3a40e69774351140bb7185e1202cdcc917589f95e16bb" },
	{ 256, 136,
	  "d1f6f91023969e82ed885c060f2fc991df46d8a8965f4044c4eac1691d08426e" },
	{ 256, 137,
	  "b0d4ccc55c0bdd5934cc9d1db746e120e52ba1e090e64df72405eca9a3d09084" },
	{ 384, 20,
	  "68d2dcf7fd4ddd0a2240c8a437305f61fb7334cfb5d0226e1bc27dc10a2e723a20d370b47743130e26ac7e3d532886bd" },
	{ 384, 104,
	  "234b8b07927fa2e1669dee2d6e3c417f2c5b6f2f92ff0532247ad0dbe53b357db20db9b1b6afad35e72305f6c7a7f888" },
	{ 384, 105,
	  "e799ae276f8c01ff7ffa21a3d2084f196ad3cb28259a9d3e25274cf061b87c4344e5e5e049d64b4f05f650b69c5f7a56" },
	{ 512, 20,
	  "eb3fbd4b2eaab8f5c504bd3a41465aacec15770a7cabac531e482f860b5ec7ba47ccb2c6f2afce8f88d22b6dc61380f23a668fd3888bb80537c0a0b86407689e" },
	{ 512, 72,
	  "e2646de40307b7af7f4683ff9558808a9910e05f1d0df0aae5ccbf4a219c18d638440f3e154b10456770593745bc8602bef4af85a7c43a87bbcb78dcc9ff294d" },
	{ 512, 73,
	  "89bfaead1af4d0dabad10ae8fc914c07330081e7381abcab54916876309312d25e623a79accab1171458680a3b4156163817d39e0850f4605c4aefbb755eef64" },
};

static void test_hmac(void)
{
	unsigned char key[145], mac[64], want[64];

	memset(key, 0x0b, sizeof key);
	for (size_t i = 0; i < sizeof hmac_vectors / sizeof hmac_vectors[0]; i++) {
		const struct ccdigest_info *di = digest_for(hmac_vectors[i].bits);
		unhex(hmac_vectors[i].mac, want);
		cchmac(di, hmac_vectors[i].key_len, key, 8, "Hi There", mac);
		check(memcmp(mac, want, di->output_size) == 0, "hmac", hmac_vectors[i].bits, hmac_vectors[i].key_len);
	}
}

int main(int argc, char **argv)
{
	for (int bits = 224; bits <= 512; bits++) {
		const struct ccdigest_info *di = digest_for(bits);
		if (di != NULL)
			check(ccdigest_oid_lookup(di->oid) == di, "oid lookup", bits, 0);
	}
	test_hmac();
	for (int i = 1; i < argc; i++)
		test_file(argv[i]);
	printf("%d checks, %d failures\n", checks, failures);
	return failures != 0;
}
