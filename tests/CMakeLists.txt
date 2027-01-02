set(TEST_SOURCES
	main.c
	cc_tests.c
	cc_priv_tests.c
	ccn_tests.c
	cczp_tests.c
	ccdigest_tests.c
	ccaes_tests.c
	ccdes_tests.c
)

add_custom_command(
	OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/test_data.h"
	COMMAND "${CMAKE_CURRENT_SOURCE_DIR}/../scripts/generate-test-data.py" ARGS "${CMAKE_CURRENT_BINARY_DIR}/test_data.h"
	DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/../scripts/generate-test-data.py" # if the generation script changes, update the test data
)
add_custom_target(generate_test_data DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/test_data.h")

include_directories(
	${CMAKE_CURRENT_SOURCE_DIR}/ctest
	"${CMAKE_CURRENT_BINARY_DIR}"
)

if (DARLING)
	add_darling_executable(test_corecrypto ${TEST_SOURCES})
	install(TARGETS test_corecrypto DESTINATION libexec/darling/usr/libexec)
else()
	add_executable(test_corecrypto ${TEST_SOURCES})
	target_link_libraries(test_corecrypto PRIVATE corecrypto)
endif()

add_dependencies(test_corecrypto generate_test_data)

# The test programs of a Darling build are Mach-O, so ctest runs them inside Darling,
# where the host file system is under /Volumes/SystemRoot.
if (DARLING)
	set(DARLING_TEST_RUNNER "darling;exec" CACHE STRING "Command that runs a Darling test binary")
	set(TEST_RUNNER ${DARLING_TEST_RUNNER})
	set(TEST_ROOT /Volumes/SystemRoot)
else()
	set(TEST_RUNNER)
	set(TEST_ROOT)
endif()

# Post-quantum KATs and negative tests (FIPS 203/204, Kyber, X-Wing).
if (DARLING)
	add_darling_executable(test_pqc_vectors standalone/pqc_vectors.c)
	install(TARGETS test_pqc_vectors DESTINATION libexec/darling/usr/libexec)
else()
	add_executable(test_pqc_vectors standalone/pqc_vectors.c)
	target_link_libraries(test_pqc_vectors PRIVATE corecrypto)
endif()

add_test(NAME pqc_vectors COMMAND ${TEST_RUNNER} $<TARGET_FILE:test_pqc_vectors>)

# EC private keys in DER (ccec_der_import_priv).
if (DARLING)
	add_darling_executable(test_ec_private_key_import standalone/ec_private_key_import.c)
	install(TARGETS test_ec_private_key_import DESTINATION libexec/darling/usr/libexec)
else()
	add_executable(test_ec_private_key_import standalone/ec_private_key_import.c)
	target_link_libraries(test_ec_private_key_import PRIVATE corecrypto)
endif()

add_test(NAME ec_private_key_import COMMAND ${TEST_RUNNER} $<TARGET_FILE:test_ec_private_key_import>)

# FIPS 202 SHAKE/XOF KATs for the backend shared by all post-quantum schemes.
# Compile fips202.c into the test binary so it also works when the dylib uses
# an exported-symbols list (the low-level SHAKE entry points stay internal).
set(FIPS202_TEST_SOURCES
	standalone/fips202_vectors.c
	${CMAKE_CURRENT_SOURCE_DIR}/../src/pqc/common/fips202.c
)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../src/pqc/common)

if (DARLING)
	add_darling_executable(test_fips202 ${FIPS202_TEST_SOURCES})
	install(TARGETS test_fips202 DESTINATION libexec/darling/usr/libexec)
else()
	add_executable(test_fips202 ${FIPS202_TEST_SOURCES})
endif()

add_test(NAME fips202_vectors COMMAND ${TEST_RUNNER} $<TARGET_FILE:test_fips202>)

# SHA-3 digest and HMAC KATs against the NIST CAVP vectors.
if (DARLING)
	add_darling_executable(test_sha3 standalone/sha3_vectors.c)
	install(TARGETS test_sha3 DESTINATION libexec/darling/usr/libexec)
else()
	add_executable(test_sha3 standalone/sha3_vectors.c)
	target_link_libraries(test_sha3 PRIVATE corecrypto)
endif()

file(GLOB SHA3_VECTORS ${CMAKE_CURRENT_SOURCE_DIR}/vectors/cavp/SHA3_*ShortMsg.rsp)
list(TRANSFORM SHA3_VECTORS PREPEND "${TEST_ROOT}")
add_test(NAME sha3_vectors COMMAND ${TEST_RUNNER} $<TARGET_FILE:test_sha3> ${SHA3_VECTORS})

# RSA signature verification KATs against the NIST CAVP vectors.
if (DARLING)
	add_darling_executable(test_rsa_verify standalone/rsa_verify_vectors.c)
	install(TARGETS test_rsa_verify DESTINATION libexec/darling/usr/libexec)
else()
	add_executable(test_rsa_verify standalone/rsa_verify_vectors.c)
	target_link_libraries(test_rsa_verify PRIVATE corecrypto)
endif()

add_test(NAME rsa_verify_vectors COMMAND ${TEST_RUNNER} $<TARGET_FILE:test_rsa_verify>
	${TEST_ROOT}${CMAKE_CURRENT_SOURCE_DIR}/vectors/cavp/SigVer15_186-3_mod1024.rsp
	${TEST_ROOT}${CMAKE_CURRENT_SOURCE_DIR}/vectors/cavp/SigVerPSS_186-3_mod1024.rsp
	${TEST_ROOT}${CMAKE_CURRENT_SOURCE_DIR}/vectors/openssl/SigVer15_odd_moduli.rsp
	${TEST_ROOT}${CMAKE_CURRENT_SOURCE_DIR}/vectors/openssl/SigVerPSS_odd_moduli.rsp)

# One-unit moduli, single-unit ccn operations and the DES weak key list.
if (DARLING)
	# ccn_abs() is not in the dylib's exported-symbols list, so compile ccn.c into the test.
	add_darling_executable(test_ccn_des standalone/ccn_des_checks.c ${CMAKE_CURRENT_SOURCE_DIR}/../src/ccn.c)
	install(TARGETS test_ccn_des DESTINATION libexec/darling/usr/libexec)
else()
	add_executable(test_ccn_des standalone/ccn_des_checks.c)
	target_link_libraries(test_ccn_des PRIVATE corecrypto)
endif()

add_test(NAME ccn_des_checks COMMAND ${TEST_RUNNER} $<TARGET_FILE:test_ccn_des>)

# EC public key validation (ccec_validate_pub, ccec_import_pub).
if (DARLING)
	add_darling_executable(test_ec_public_key_validation standalone/ec_public_key_validation.c)
	install(TARGETS test_ec_public_key_validation DESTINATION libexec/darling/usr/libexec)
else()
	add_executable(test_ec_public_key_validation standalone/ec_public_key_validation.c)
	target_link_libraries(test_ec_public_key_validation PRIVATE corecrypto)
endif()

add_test(NAME ec_public_key_validation COMMAND ${TEST_RUNNER} $<TARGET_FILE:test_ec_public_key_validation>)

# RC4 keystream KATs from RFC 6229.
if (DARLING)
	add_darling_executable(test_ccrc4 standalone/ccrc4_vectors.c)
	install(TARGETS test_ccrc4 DESTINATION libexec/darling/usr/libexec)
else()
	add_executable(test_ccrc4 standalone/ccrc4_vectors.c)
	target_link_libraries(test_ccrc4 PRIVATE corecrypto)
endif()

add_test(NAME ccrc4_vectors COMMAND ${TEST_RUNNER} $<TARGET_FILE:test_ccrc4>)

# RSA encryption encodings (RFC 8017) against encoded messages made by OpenSSL.
if (DARLING)
	add_darling_executable(test_rsa_eme standalone/rsa_eme_vectors.c)
	install(TARGETS test_rsa_eme DESTINATION libexec/darling/usr/libexec)
else()
	add_executable(test_rsa_eme standalone/rsa_eme_vectors.c)
	target_link_libraries(test_rsa_eme PRIVATE corecrypto)
endif()

add_test(NAME rsa_eme_vectors COMMAND ${TEST_RUNNER} $<TARGET_FILE:test_rsa_eme>
	${TEST_ROOT}${CMAKE_CURRENT_SOURCE_DIR}/vectors/openssl/rsa_eme.txt)
