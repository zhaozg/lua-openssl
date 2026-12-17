/***
 * pkey KEM (Key Encapsulation Mechanism) module
 *
 * Provides encapsulate/decapsulate operations for KEM algorithms such as
 * ML-KEM (Kyber, FIPS 203), RSA-KEM and the KEMs an OQS provider adds.
 *
 * The operations go through EVP_PKEY_encapsulate() / EVP_PKEY_decapsulate(),
 * added in OpenSSL 3.0.  They are a pair of their own: EVP_PKEY_encrypt() /
 * EVP_PKEY_decrypt() exist for asymmetric ciphers (RSA, SM2) and answer
 * "operation not supported for this keytype" when handed a KEM key.
 *
 * Presence of the API is decided by LUAOPENSSL_HAVE_EVP_KEM in private.h; on a
 * build without it (LibreSSL, OpenSSL < 3.0) the functions stay callable and
 * report that, so a caller does not have to know which OpenSSL it sits on.
 *
 * @module pkey.kem
 * @see pkey.pqc_names
 * @usage
 *   local openssl = require('openssl')
 *   local pkey = openssl.pkey
 *
 *   local key = pkey.new('ML-KEM-768')     -- needs OpenSSL 3.5+ or a provider
 *   local ct, secret = pkey.encapsulate(pkey.get_public(key))
 *   assert(pkey.decapsulate(key, ct) == secret)
 */
#include "pkey.h"

/* Push the "not in this build" answer.  Same shape as a failed operation,
 * (nil, message), so `local ct, err = pkey.encapsulate(k)` works everywhere. */
static int
push_kem_unavailable(lua_State *L, const char *operation)
{
  lua_pushnil(L);
  lua_pushfstring(L, "EVP_PKEY_%s is not available in this OpenSSL build "
                     "(needs OpenSSL 3.0 or newer)", operation);
  return 2;
}


/* A failed KEM operation does not always leave anything in the error queue:
 * ML-KEM answers a ciphertext of the wrong length with a bare 0.  Reporting
 * ERR_get_error() == 0 to the caller would give it "UNKNOWN ERROR" and no
 * code, so fall back to a message that names the operation. */
static int
push_kem_failure(lua_State *L, int ret, const char *fallback)
{
  if (ERR_peek_error() != 0)
    return openssl_pushresult(L, ret);

  lua_pushnil(L);
  lua_pushstring(L, fallback);
  lua_pushnil(L);            /* kept so the arity stays (nil, msg, code) */
  return 3;
}
/***
Encapsulate a shared secret to a public KEM key.

Generates an ephemeral secret, encapsulates it to the public key and returns
both halves: the ciphertext (the "wrapped key" to send) and the shared secret
(which never leaves the caller).  The matching private key turns the ciphertext
back into the same shared secret with @{decapsulate}.

The buffer sizes are negotiated with OpenSSL (a query pass with NULL outputs)
rather than guessed, so this works for any KEM algorithm rather than only for
ML-KEM's fixed sizes.

 * @function encapsulate
 * @tparam openssl.evp_pkey pkey public KEM key
 * @treturn string ciphertext the encapsulated key, e.g. 1088 bytes for ML-KEM-768
 * @treturn string shared_secret the derived shared secret, 32 bytes for ML-KEM
 * @treturn[3] nil the operation failed
 * @treturn[3] string error message
 * @treturn[3] number OpenSSL error code
 * @see openssl/evp.h:EVP_PKEY_encapsulate
 * @see openssl/evp.h:EVP_PKEY_encapsulate_init
 * @usage
 * local key = pkey.new("ML-KEM-768")
 * local pub = pkey.get_public(key)
 * local ct, ss = pkey.encapsulate(pub)
 * assert(ct and #ss == 32)
 * local ss2 = pkey.decapsulate(key, ct)
 * assert(ss == ss2)
 */
int
openssl_encapsulate(lua_State *L)
{
#ifndef LUAOPENSSL_HAVE_EVP_KEM
  CHECK_OBJECT(1, EVP_PKEY, "openssl.evp_pkey");
  return push_kem_unavailable(L, "encapsulate");
#else
  EVP_PKEY      *pkey = CHECK_OBJECT(1, EVP_PKEY, "openssl.evp_pkey");
  EVP_PKEY_CTX  *ctx = NULL;
  unsigned char *ct = NULL;
  unsigned char *ss = NULL;
  size_t         ct_len = 0;
  size_t         ss_len = 0;
  int            ret = 0;

  /* A private key also carries its public half, so OpenSSL would happily
   * encapsulate to it and hide a mistake the caller should see: the returned
   * shared secret would be known to whoever holds the private key. */
  if (openssl_pkey_is_private(pkey)) {
    lua_pushnil(L);
    lua_pushstring(L, "encapsulate needs a public key (see pkey.get_public)");
    return 2;
  }

  /* The error queue still holds whatever unrelated call failed last (a provider
   * probe at load time, a failed key load).  Without clearing it, the failure
   * below would report that stale message instead of its own -- which is how
   * a broken encapsulation used to be reported as "could not load the shared
   * library". */
  ERR_clear_error();

  ctx = EVP_PKEY_CTX_new(pkey, NULL);
  if (ctx == NULL)
    goto err;

  ret = EVP_PKEY_encapsulate_init(ctx, NULL);
  if (ret <= 0)
    goto err;

  /* First pass with NULL outputs: OpenSSL writes the lengths it wants. */
  ret = EVP_PKEY_encapsulate(ctx, NULL, &ct_len, NULL, &ss_len);
  if (ret <= 0)
    goto err;

  ct = OPENSSL_malloc(ct_len);
  ss = OPENSSL_malloc(ss_len);
  if (ct == NULL || ss == NULL) {
    ret = 0;
    goto err;
  }

  /* Second pass: the real thing.  Both lengths are in/out parameters, so they
   * must still hold the sizes learned above. */
  ret = EVP_PKEY_encapsulate(ctx, ct, &ct_len, ss, &ss_len);
  if (ret <= 0)
    goto err;

  lua_pushlstring(L, (const char *)ct, ct_len);
  lua_pushlstring(L, (const char *)ss, ss_len);
  OPENSSL_free(ct);
  OPENSSL_free(ss);
  EVP_PKEY_CTX_free(ctx);
  return 2;

err:
  OPENSSL_free(ct);
  OPENSSL_free(ss);
  EVP_PKEY_CTX_free(ctx);
  return push_kem_failure(L, ret, "encapsulate failed (OpenSSL reported no detail)");
#endif
}

/***
Decapsulate a shared secret with a private KEM key.

Turns a ciphertext produced by @{encapsulate} back into the shared secret.  A
ciphertext of the wrong length fails; a corrupted ciphertext of the right length
is handled the way ML-KEM defines (implicit rejection): the call succeeds and
returns a different, unrelated secret, so a mismatch shows up when the secret is
used, not here.

 * @function decapsulate
 * @tparam openssl.evp_pkey pkey private KEM key
 * @tparam string ciphertext the encapsulated key from encapsulate()
 * @treturn string shared_secret the derived shared secret
 * @treturn[2] nil the operation failed
 * @treturn[2] string error message
 * @treturn[2] number OpenSSL error code
 * @see openssl/evp.h:EVP_PKEY_decapsulate
 * @see openssl/evp.h:EVP_PKEY_decapsulate_init
 * @usage
 * local key = pkey.new("ML-KEM-768")
 * local pub = pkey.get_public(key)
 * local ct, ss1 = pkey.encapsulate(pub)
 * local ss2 = pkey.decapsulate(key, ct)
 * assert(ss1 == ss2)
 */
int
openssl_decapsulate(lua_State *L)
{
#ifndef LUAOPENSSL_HAVE_EVP_KEM
  CHECK_OBJECT(1, EVP_PKEY, "openssl.evp_pkey");
  luaL_checklstring(L, 2, NULL);
  return push_kem_unavailable(L, "decapsulate");
#else
  EVP_PKEY      *pkey = CHECK_OBJECT(1, EVP_PKEY, "openssl.evp_pkey");
  size_t         ct_len = 0;
  const char    *ct = luaL_checklstring(L, 2, &ct_len);
  EVP_PKEY_CTX  *ctx = NULL;
  unsigned char *ss = NULL;
  size_t         ss_len = 0;
  int            ret = 0;

  if (!openssl_pkey_is_private(pkey)) {
    lua_pushnil(L);
    lua_pushstring(L, "decapsulate needs a private key");
    return 2;
  }

  ERR_clear_error();

  ctx = EVP_PKEY_CTX_new(pkey, NULL);
  if (ctx == NULL)
    goto err;

  ret = EVP_PKEY_decapsulate_init(ctx, NULL);
  if (ret <= 0)
    goto err;

  /* Same two passes as in encapsulate: ask for the length, then fill. */
  ret = EVP_PKEY_decapsulate(ctx, NULL, &ss_len, (const unsigned char *)ct, ct_len);
  if (ret <= 0)
    goto err;

  ss = OPENSSL_malloc(ss_len);
  if (ss == NULL) {
    ret = 0;
    goto err;
  }

  ret = EVP_PKEY_decapsulate(ctx, ss, &ss_len, (const unsigned char *)ct, ct_len);
  if (ret <= 0)
    goto err;

  lua_pushlstring(L, (const char *)ss, ss_len);
  OPENSSL_free(ss);
  EVP_PKEY_CTX_free(ctx);
  return 1;

err:
  OPENSSL_free(ss);
  EVP_PKEY_CTX_free(ctx);
  return push_kem_failure(L, ret,
                          "decapsulate failed (OpenSSL reported no detail; "
                          "is the ciphertext the right length?)");
#endif
}
