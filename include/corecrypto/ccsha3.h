#ifndef _CORECRYPTO_CCSHA3_H_
#define _CORECRYPTO_CCSHA3_H_

#include <corecrypto/ccdigest.h>

// FIPS 202: the state is Keccak-f[1600] and the block size is the rate
#define CCSHA3_STATE_SIZE 200

#define CCSHA3_224_OUTPUT_SIZE 28
#define CCSHA3_256_OUTPUT_SIZE 32
#define CCSHA3_384_OUTPUT_SIZE 48
#define CCSHA3_512_OUTPUT_SIZE 64

#define CCSHA3_224_BLOCK_SIZE 144
#define CCSHA3_256_BLOCK_SIZE 136
#define CCSHA3_384_BLOCK_SIZE 104
#define CCSHA3_512_BLOCK_SIZE 72

// Object identifiers from the NIST Computer Security Objects Register
#define CC_DIGEST_OID_SHA3_224  OID_DEF("\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x07")
#define CC_DIGEST_OID_SHA3_256  OID_DEF("\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x08")
#define CC_DIGEST_OID_SHA3_384  OID_DEF("\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x09")
#define CC_DIGEST_OID_SHA3_512  OID_DEF("\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x0a")

const struct ccdigest_info *ccsha3_224_di(void);
const struct ccdigest_info *ccsha3_256_di(void);
const struct ccdigest_info *ccsha3_384_di(void);
const struct ccdigest_info *ccsha3_512_di(void);

#endif /* _CORECRYPTO_CCSHA3_H_ */
