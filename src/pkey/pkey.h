/***
 * pkey module internal header
 * Shared declarations for pkey sub-modules
 */
#ifndef LUA_OPENSSL_PKEY_H
#define LUA_OPENSSL_PKEY_H

#include "../openssl.h"
#include "../private.h"

/* OSSL_ITEM is OpenSSL 3.0+ (defined in <openssl/core.h>);
 * provide our own for older versions.  The struct has
 *   unsigned int id;
 *   void *ptr;
 * but we only ever store const char * in ptr. */
#if OPENSSL_VERSION_NUMBER < 0x30000000L || defined(LIBRESSL_VERSION_NUMBER)
# ifndef OSSL_ITEM
struct luaopenssl_ossl_item {
  unsigned int  id;
  const char   *ptr;
};
#  define OSSL_ITEM struct luaopenssl_ossl_item
# endif
#endif

/* Forward declarations for functions used across pkey sub-modules */

/* Type mapping - used by read.c and core.c */
int luaopenssl_pkey_name2type(const char *name);
const char *luaopenssl_pkey_type2name(int type);

/* PQC helpers -- evp_pkey_is_pqc_sig() returns 1 for a PQC signature
 * algorithm (ML-DSA, Falcon, SLH-DSA) that hashes internally;
 * evp_pkey_needs_null_digest() is the superset that also covers EdDSA and
 * keymgmt-only keys.  Both are declared in ../private.h together with
 * openssl_pkey_is_sm2(), because the X.509 family (x509.c, csr.c, crl.c,
 * cms.c) calls them too through get_digest_for_pkey(). */

/* Key operations exposed to other modules */
int openssl_pkey_is_private1(lua_State *L);
int openssl_pkey_read(lua_State *L);
int openssl_pkey_new(lua_State *L);
int openssl_pkey_export(lua_State *L);
int openssl_pkey_free(lua_State *L);
int openssl_pkey_parse(lua_State *L);
int openssl_pkey_encrypt(lua_State *L);
int openssl_pkey_decrypt(lua_State *L);
int openssl_pkey_get_public(lua_State *L);
int openssl_pkey_ctx(lua_State *L);
int openssl_pkey_bits(lua_State *L);
int openssl_pkey_missing_parameters(lua_State *L);

/* EVP_PKEY_CTX operations */
int openssl_pkey_ctx_new(lua_State *L);
int openssl_pkey_ctx_free(lua_State *L);
int openssl_pkey_ctx_keygen(lua_State *L);
int openssl_pkey_ctx_ctrl(lua_State *L);
int openssl_pkey_ctx_decrypt_init(lua_State *L);
int openssl_pkey_ctx_encrypt_init(lua_State *L);
int openssl_pkey_ctx_verify_init(lua_State *L);
int openssl_pkey_ctx_sign_init(lua_State *L);
int openssl_pkey_ctx_decrypt(lua_State *L);
int openssl_pkey_ctx_encrypt(lua_State *L);
int openssl_pkey_ctx_verify(lua_State *L);
int openssl_pkey_ctx_sign(lua_State *L);

/* Sign/verify/derive/seal/open */
int openssl_sign(lua_State *L);
int openssl_verify(lua_State *L);
int openssl_derive(lua_State *L);

/* KEM (Key Encapsulation Mechanism) operations */
int openssl_encapsulate(lua_State *L);
int openssl_decapsulate(lua_State *L);
int openssl_seal(lua_State *L);
int openssl_open(lua_State *L);
int openssl_seal_init(lua_State *L);
int openssl_seal_update(lua_State *L);
int openssl_seal_final(lua_State *L);
int openssl_open_init(lua_State *L);
int openssl_open_update(lua_State *L);
int openssl_open_final(lua_State *L);

/* Engine support */
#ifndef OPENSSL_NO_ENGINE
int openssl_pkey_set_engine(lua_State *L);
#endif

/* SM2 support */
#if defined(OPENSSL_SUPPORT_SM2)
int openssl_pkey_as_sm2(lua_State *L);
#endif

/* luaL_Reg arrays defined in core.c */
extern luaL_Reg pkey_funcs[];
extern luaL_Reg pkey_ctx_funcs[];

#endif /* LUA_OPENSSL_PKEY_H */
