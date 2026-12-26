#include <corecrypto/ccrng_system.h>
#include <corecrypto/cc_error.h>
#include <stdio.h>

static int getrandom_entropy(struct ccrng_state* rng, size_t count, void* out);
extern int getentropy(void* buf, size_t len);

int ccrng_system_init(struct ccrng_system_state* rng)
{
	rng->generate = getrandom_entropy;
	return 0;
}

void ccrng_system_done(struct ccrng_system_state* rng)
{
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}

static int getrandom_entropy(struct ccrng_state* rng, size_t count, void* out)
{
	uint8_t* p = out;

	while (count > 0) {
		// getentropy(2) takes at most 256 bytes a call.
		const size_t chunk = count < 256 ? count : 256;
		if (getentropy(p, chunk) != 0)
			return CCERR_DEVICE;
		p += chunk;
		count -= chunk;
	}
	return 0;
}

