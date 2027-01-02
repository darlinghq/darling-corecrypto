/*
 * This file is part of Darling.
 *
 * Copyright (C) 2027 Lubos Dolezel
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

// The RSA encryption encodings of RFC 8017 against encoded messages made by OpenSSL, and their error cases.
// Usage: rsa_eme_vectors FILE

#include <corecrypto/ccrsa_priv.h>
#include <corecrypto/ccrng.h>
#include <corecrypto/ccsha1.h>
#include <corecrypto/ccsha2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_K 512

static int failures;

static void check(int ok, const char* what, int line)
{
	if (!ok) {
		printf("FAIL: %s (vector line %d)\n", what, line);
		failures++;
	}
}

// A generator that hands out the bytes it was given, and zeros after them.
static const uint8_t* fixed_bytes;
static size_t fixed_left;

static int fixed_generate(struct ccrng_state* rng, size_t length, void* out)
{
	(void)rng;
	uint8_t* to = out;
	for (size_t i = 0; i < length; i++) {
		to[i] = fixed_left ? *fixed_bytes : 0;
		if (fixed_left) {
			fixed_bytes++;
			fixed_left--;
		}
	}
	return 0;
}

static size_t from_hex(const char* text, uint8_t* out)
{
	size_t length = 0;
	if (strcmp(text, "-") != 0) {
		for (; text[0] && text[1]; text += 2) {
			unsigned value;
			sscanf(text, "%2x", &value);
			out[length++] = value;
		}
	}
	return length;
}

static int decode(const struct ccdigest_info* di, const uint8_t* em, size_t k, uint8_t* out, size_t* out_len,
		const uint8_t* label, size_t label_len)
{
	cc_unit units[ccn_nof_size(MAX_K)];

	ccn_read_uint(ccn_nof_size(k), units, k, em);
	if (di)
		return ccrsa_oaep_decode_parameter(di, out_len, out, k, units, label_len, label);
	return ccrsa_eme_pkcs1v15_decode(out_len, out, k, units);
}

int main(int argc, char** argv)
{
	static char text[8192];
	struct ccrng_state rng = { .generate = fixed_generate };
	FILE* file = argc > 1 ? fopen(argv[1], "r") : NULL;
	int line = 0, vectors = 0;

	if (!file) {
		printf("FAIL: cannot open the vector file\n");
		return 1;
	}
	while (fgets(text, sizeof(text), file)) {
		char* field[6];
		int count = 0;

		line++;
		if (text[0] == '#')
			continue;
		for (char* token = strtok(text, " \n"); token && count < 6; token = strtok(NULL, " \n"))
			field[count++] = token;
		if (count != 6)
			continue;

		const struct ccdigest_info* di = NULL;
		if (strcmp(field[0], "oaep") == 0)
			di = strcmp(field[1], "sha1") == 0 ? ccsha1_di() : strcmp(field[1], "sha256") == 0 ? ccsha256_di() : ccsha512_di();

		static uint8_t label[MAX_K], message[MAX_K], random[MAX_K], em[MAX_K], out[MAX_K], back[MAX_K];
		size_t label_len = from_hex(field[2], label), message_len = from_hex(field[3], message);
		size_t random_len = from_hex(field[4], random), k = from_hex(field[5], em);
		cc_unit units[ccn_nof_size(MAX_K)];
		size_t length;
		int err;

		vectors++;
		length = MAX_K;
		err = decode(di, em, k, out, &length, label, label_len);
		check(err == 0 && length == message_len && memcmp(out, message, message_len) == 0, "decode", line);

		fixed_bytes = random;
		fixed_left = random_len;
		memset(units, 0xff, sizeof(units));
		err = di ? ccrsa_oaep_encode_parameter(di, &rng, k, units, message_len, message, label_len, label)
			: ccrsa_eme_pkcs1v15_encode(&rng, k, units, message_len, message);
		check(err == 0, "encode", line);
		ccn_write_uint_padded(ccn_nof_size(k), units, k, back);
		check(memcmp(back, em, k) == 0, "encoding differs from OpenSSL's", line);

		// a message one byte longer than the key can take, and an output buffer one byte too small
		size_t limit = di ? k - 2 * di->output_size - 2 : k - 11;
		static uint8_t long_message[MAX_K];
		err = di ? ccrsa_oaep_encode_parameter(di, &rng, k, units, limit + 1, long_message, 0, NULL)
			: ccrsa_eme_pkcs1v15_encode(&rng, k, units, limit + 1, long_message);
		check(err != 0, "too long a message is refused", line);
		if (message_len) {
			length = message_len - 1;
			check(decode(di, em, k, out, &length, label, label_len) != 0, "short output buffer is refused", line);
		}

		// damage in the first bytes, and for OAEP anywhere or with another label
		for (int at = 0; at < 2; at++) {
			em[at] ^= 0x01;
			length = MAX_K;
			check(decode(di, em, k, out, &length, label, label_len) != 0, "damaged encoding is refused", line);
			em[at] ^= 0x01;
		}
		if (di) {
			em[k - 1] ^= 0x80;
			length = MAX_K;
			check(decode(di, em, k, out, &length, label, label_len) != 0, "damaged last byte is refused", line);
			em[k - 1] ^= 0x80;
			length = MAX_K;
			check(decode(di, em, k, out, &length, (const uint8_t*)"other", 5) != 0, "another label is refused", line);
		} else {
			// a padding string of seven bytes
			memset(em, 0x55, k);
			em[0] = 0;
			em[1] = 2;
			em[9] = 0;
			length = MAX_K;
			check(decode(NULL, em, k, out, &length, NULL, 0) != 0, "a short padding string is refused", line);
		}
	}
	fclose(file);

	printf("%d vectors, %d failures\n", vectors, failures);
	return failures != 0 || vectors == 0;
}
