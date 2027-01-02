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

// The message encodings of RSA encryption, from RFC 8017: RSAES-OAEP (section 7.1) and RSAES-PKCS1-v1_5
// (section 7.2). The encoded message EM is as long as the modulus; the callers do the RSA operation on it as a
// number, so it is handed over in ccn units. Decoding looks at every byte before it decides, and reports every
// fault alike, so that its time and result do not tell one fault from another.

#include <corecrypto/ccrsa_priv.h>
#include <corecrypto/ccdigest.h>
#include <corecrypto/ccrng.h>
#include <stdint.h>
#include <string.h>

// 1 if x is zero, otherwise 0, without a branch
static uint32_t is_zero(uint32_t x)
{
	return 1 ^ ((x | (0u - x)) >> 31);
}

// MGF1 (RFC 8017 appendix B.2.1), XORed into `to`
static void mgf1_xor(const struct ccdigest_info* di, uint8_t* to, size_t to_len, const uint8_t* seed, size_t seed_len)
{
	uint8_t block[seed_len + 4];
	uint8_t digest[di->output_size];
	uint32_t counter = 0;

	memcpy(block, seed, seed_len);
	for (size_t done = 0; done < to_len; counter++) {
		block[seed_len] = counter >> 24;
		block[seed_len + 1] = counter >> 16;
		block[seed_len + 2] = counter >> 8;
		block[seed_len + 3] = counter;
		ccdigest(di, sizeof(block), block, digest);
		for (size_t i = 0; i < di->output_size && done < to_len; i++)
			to[done++] ^= digest[i];
	}
	cc_clear(sizeof(block), block);
	cc_clear(sizeof(digest), digest);
}

int ccrsa_oaep_encode_parameter(const struct ccdigest_info* di,
                                struct ccrng_state *rng,
                                size_t r_size, cc_unit *r,
                                size_t message_len, const uint8_t *message,
                                size_t parameter_data_len, const uint8_t *parameter_data)
{
	size_t h = di->output_size;

	// 7.1.1 step 1: mLen <= k - 2hLen - 2
	if (r_size < 2 * h + 2 || message_len > r_size - 2 * h - 2)
		return -1;

	uint8_t em[r_size];
	uint8_t* seed = em + 1;
	uint8_t* db = seed + h;
	size_t db_len = r_size - h - 1;

	// EM = 00 || maskedSeed || maskedDB, DB = lHash || PS || 01 || M
	memset(em, 0, r_size);
	ccdigest(di, parameter_data_len, parameter_data, db);
	db[db_len - message_len - 1] = 0x01;
	if (message_len)
		memcpy(db + db_len - message_len, message, message_len);

	int err = ccrng_generate(rng, h, seed);
	if (err == 0) {
		mgf1_xor(di, db, db_len, seed, h);
		mgf1_xor(di, seed, h, db, db_len);
		err = ccn_read_uint(ccn_nof_size(r_size), r, r_size, em);
	}
	cc_clear(r_size, em);
	return err;
}

int ccrsa_oaep_decode_parameter(const struct ccdigest_info* di,
                                size_t *r_len, uint8_t *r,
                                size_t s_size, cc_unit *s,
                                size_t parameter_data_len, const uint8_t *parameter_data)
{
	size_t h = di->output_size;

	if (s_size < 2 * h + 2)
		return -1;

	uint8_t em[s_size];
	uint8_t label_hash[h];
	uint8_t* seed = em + 1;
	uint8_t* db = seed + h;
	size_t db_len = s_size - h - 1;

	ccn_write_uint_padded(ccn_nof_size(s_size), s, s_size, em);
	ccdigest(di, parameter_data_len, parameter_data, label_hash);
	mgf1_xor(di, seed, h, db, db_len);
	mgf1_xor(di, db, db_len, seed, h);

	// 7.1.2 step 3g: the first byte is zero, lHash matches, and zeros lead up to a 01
	uint32_t difference = em[0];
	for (size_t i = 0; i < h; i++)
		difference |= db[i] ^ label_hash[i];

	uint32_t looking = 1, bad = 1 ^ is_zero(difference);
	size_t separator = 0;
	for (size_t i = h; i < db_len; i++) {
		uint32_t one = is_zero(db[i] ^ 0x01), zero = is_zero(db[i]);
		size_t take = (size_t)0 - (size_t)(looking & one);
		separator = (separator & ~take) | (i & take);
		bad |= looking & (one ^ 1) & (zero ^ 1);
		looking &= one ^ 1;
	}
	bad |= looking;

	int err = -1;
	if (!bad && db_len - separator - 1 <= *r_len) {
		*r_len = db_len - separator - 1;
		memcpy(r, db + separator + 1, *r_len);
		err = 0;
	}
	cc_clear(s_size, em);
	return err;
}

int ccrsa_eme_pkcs1v15_encode(struct ccrng_state *rng,
		size_t r_size, cc_unit *r, size_t s_size,
		const uint8_t *s)
{
	// 7.2.1 step 1: mLen <= k - 11
	if (r_size < 11 || s_size > r_size - 11)
		return -1;

	uint8_t em[r_size];
	size_t ps_len = r_size - s_size - 3;

	// EM = 00 || 02 || PS || 00 || M, PS of nonzero random bytes
	em[0] = 0x00;
	em[1] = 0x02;
	int err = ccrng_generate(rng, ps_len, em + 2);
	for (size_t i = 0; err == 0 && i < ps_len; i++) {
		while (err == 0 && em[2 + i] == 0)
			err = ccrng_generate(rng, 1, em + 2 + i);
	}
	if (err == 0) {
		em[2 + ps_len] = 0x00;
		if (s_size)
			memcpy(em + 3 + ps_len, s, s_size);
		err = ccn_read_uint(ccn_nof_size(r_size), r, r_size, em);
	}
	cc_clear(r_size, em);
	return err;
}

int ccrsa_eme_pkcs1v15_decode(size_t *r_size, uint8_t *r,
		size_t s_size, cc_unit *s)
{
	if (s_size < 11)
		return -1;

	uint8_t em[s_size];

	ccn_write_uint_padded(ccn_nof_size(s_size), s, s_size, em);

	// 7.2.2 step 3: 00 || 02 || at least eight nonzero bytes || 00 || M
	uint32_t looking = 1, bad = 1 ^ is_zero(em[0] | (em[1] ^ 0x02));
	size_t separator = 0;
	for (size_t i = 2; i < s_size; i++) {
		uint32_t zero = is_zero(em[i]);
		size_t take = (size_t)0 - (size_t)(looking & zero);
		separator = (separator & ~take) | (i & take);
		looking &= zero ^ 1;
	}
	bad |= looking;
	bad |= separator < 10;

	int err = -1;
	if (!bad && s_size - separator - 1 <= *r_size) {
		*r_size = s_size - separator - 1;
		memcpy(r, em + separator + 1, *r_size);
		err = 0;
	}
	cc_clear(s_size, em);
	return err;
}
