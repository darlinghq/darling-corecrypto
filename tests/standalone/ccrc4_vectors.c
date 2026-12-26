/*
 * Copyright (C) 2026 Lubos Dolezel
 *
 * RC4 keystream vectors from RFC 6229: the keys 01 02 03 ... of each length,
 * at stream offsets 0, 240 and 4096. The stream is produced in uneven pieces,
 * so the state has to carry over between calls.
 */
#include <corecrypto/ccrc4.h>
#include <stdio.h>
#include <string.h>

static const struct {
	size_t key_length;
	const char *at0, *at240, *at4096;
} vectors[] = {
	{ 5,  "b2396305f03dc027ccc3524a0a1118a8", "28cb1132c96ce286421dcaadb8b69eae", "ff25b58995996707e51fbdf08b34d875" },
	{ 7,  "293f02d47f37c9b633f2af5285feb46b", "914f02531c9218810df60f67e338154c", "e74b0b9731227fd37c0ec08a47ddd8b8" },
	{ 8,  "97ab8a1bf0afb96132f2f67258da15a8", "9636ebc9841926f4f7d1f362bddf6e18", "3fb46e2c8f0f068edce8cdcd7dfc5862" },
	{ 10, "ede3b04643e586cc907dc21851709902", "3cfd6cb58ee0fdde640176ad0000044d", "08b6be45124a43e2eb77953f84dc8553" },
	{ 16, "9ac7cc9a609d1ef7b2932899cde41b97", "065902e4b620f6cc36c8589f66432f2b", "a36a4c301ae8ac13610ccbc12256cacc" },
	{ 24, "0595e57fe5f0bb3c706edac8a4b2db11", "b06b9b1e195d13d8f4a7995c4553ac05", "3cb0f3b5020a98b82af9fe154484a168" },
	{ 32, "eaa6bd25880bf93d3f5d1e4ca2611d91", "114ae344ded71b35f2e60febad727fd8", "f3e4c0a2e02d1d01f7f0a74618af2b48" },
};

static int failures;

static void check(size_t key_length, size_t offset, const unsigned char *stream, const char *expected)
{
	char hex[33];

	for (int i = 0; i < 16; i++)
		sprintf(hex + 2 * i, "%02x", stream[offset + i]);
	if (strcmp(hex, expected) != 0) {
		printf("FAIL: %zu bit key at offset %zu gave %s\n", key_length * 8, offset, hex);
		failures++;
	}
}

int main(void)
{
	static unsigned char stream[4112], zeros[4112];
	const struct ccrc4_info *rc4 = ccrc4();
	unsigned char key[32];

	if (rc4 == NULL) {
		printf("FAIL: ccrc4() is NULL\n");
		return 1;
	}
	for (int i = 0; i < 32; i++)
		key[i] = i + 1;

	for (size_t v = 0; v < sizeof(vectors) / sizeof(vectors[0]); v++) {
		unsigned long long context[256];
		size_t done = 0, piece = 1;

		if (rc4->size > sizeof(context)) {
			printf("FAIL: context size %zu\n", rc4->size);
			return 1;
		}
		rc4->init((ccrc4_ctx *)context, vectors[v].key_length, key);
		while (done < sizeof(stream)) {
			size_t n = piece < sizeof(stream) - done ? piece : sizeof(stream) - done;

			rc4->crypt((ccrc4_ctx *)context, n, zeros + done, stream + done);
			done += n;
			piece += 3;
		}
		check(vectors[v].key_length, 0, stream, vectors[v].at0);
		check(vectors[v].key_length, 240, stream, vectors[v].at240);
		check(vectors[v].key_length, 4096, stream, vectors[v].at4096);
	}

	printf(failures ? "FAILED: %d failure(s)\n" : "OK\n", failures);
	return failures != 0;
}
