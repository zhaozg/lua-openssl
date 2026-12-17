/*=========================================================================*\
* misc.h
* misc routines for lua-openssl binding
*
* Author:  george zhao <zhaozg(at)gmail.com>
\*=========================================================================*/

/***
misc module with utility functions for lua-openssl

This module provides various utility functions and helpers that are
used throughout the lua-openssl library for data conversion,
formatting, and common operations.

@module misc
@usage
  misc = require('openssl').misc
*/
#include "openssl.h"
#include "private.h"
const char *format[] = { "auto", "der", "pem", "smime", NULL };

BIO *
load_bio_object(lua_State *L, int idx)
{
  BIO *bio = NULL;
  if (lua_isstring(L, idx)) {
    size_t      l = 0;
    const char *ctx = lua_tolstring(L, idx, &l);
    /* read only */
    bio = (BIO *)BIO_new_mem_buf((void *)ctx, l);
  } else if (auxiliar_getclassudata(L, "openssl.bio", idx)) {
    bio = CHECK_OBJECT(idx, BIO, "openssl.bio");
    BIO_up_ref(bio);
  } else
    luaL_argerror(L, idx, "only support string or openssl.bio");
  return bio;
}

int
bio_is_der(BIO *bio)
{
  byte head[1];
  int  len = BIO_read(bio, head, sizeof(head));
  (void)BIO_reset(bio);
  if (len == sizeof(head) && head[0] == 0x30) return 1;

  return 0;
}

const EVP_MD *
opt_digest(lua_State *L, int idx, const char *alg)
{
  const EVP_MD *md = NULL;
  switch (lua_type(L, idx)) {
  case LUA_TSTRING:
    md = EVP_get_digestbyname(lua_tostring(L, idx));
    break;
  case LUA_TNUMBER:
    md = EVP_get_digestbynid(lua_tointeger(L, idx));
    break;
  case LUA_TUSERDATA:
    if (auxiliar_getclassudata(L, "openssl.asn1_object", idx))
      md = EVP_get_digestbyobj(CHECK_OBJECT(idx, ASN1_OBJECT, "openssl.asn1_object"));
    else if (auxiliar_getclassudata(L, "openssl.evp_digest", idx))
      md = CHECK_OBJECT(idx, EVP_MD, "openssl.evp_digest");
    break;
  case LUA_TNONE:
  case LUA_TNIL:
    if (alg != NULL) md = EVP_get_digestbyname(alg);
    break;
  }

  if (alg != NULL && md == NULL) {
    luaL_argerror(L, idx, "must be a string, NID number or asn1_object identity digest method");
  }

  return md;
}

const EVP_MD *
get_digest(lua_State *L, int idx, const char *alg)
{
  const EVP_MD *md = opt_digest(L, idx, alg);
  if (md == NULL)
    luaL_argerror(L, idx, "must be a string, NID number or asn1_object identity digest method");
  return md;
}

/* ---------------------------------------------------------------------------
 * "which digest does this key want?"
 *
 * A signature algorithm can carry its own hash.  EdDSA (Ed25519/Ed448) and
 * the PQC signature algorithms (ML-DSA, SLH-DSA, Falcon) hash internally and
 * must be handed a NULL EVP_MD; SM2 signs SM3 for the same reason.  Passing
 * SHA256 to them is not a "wrong digest" the caller can fix by trying
 * another one -- EVP_DigestSignInit() refuses the pair outright, so
 * X509_sign(), X509_REQ_sign() and X509_CRL_sign() fail with an error nobody
 * can act on.
 *
 * Every call site used to ask get_digest(L, i, "sha256") and therefore an
 * ML-DSA or SM2 certificate could not be produced from Lua at all, while
 * pkey:sign() -- which had the same check bolted on locally in
 * src/pkey/sign.c -- signed a plain message with the very same key.
 *
 * The knowledge lives in evp_pkey_needs_null_digest() (src/pkey/core.c) and
 * openssl_pkey_is_sm2() (src/pkey.c); nothing here compares version numbers.
 * ------------------------------------------------------------------------- */

/* Spellings that mean "no digest" where OpenSSL accepts them: the command
 * line writes NULL, other bindings write "none".  Recognised only where a key
 * is involved (get_digest_for_pkey()); digest.new("NULL") still resolves
 * through the object database to EVP_md_null() exactly as before. */
static int
openssl_is_null_digest_name(const char *name)
{
  return name != NULL && (strcasecmp(name, "NULL") == 0 || strcasecmp(name, "none") == 0);
}

/* Is this key an SM2 key as far as OpenSSL is concerned?
 *
 * 3.x and Tongsuo report NID_sm2 for an SM2 key -- freshly generated or read
 * back from DER/PEM -- and so does 1.1.1 once the key has been aliased with
 * pkey:as_sm2() (EVP_PKEY_set_alias_type(pkey, EVP_PKEY_SM2)).
 *
 * An SM2-curve key that was never aliased is an ordinary EC key on 1.1.1, and
 * the EC pkey method there refuses SM3 outright: its EVP_PKEY_CTRL_MD handler
 * lists sha1 to sha512 plus the sha3 family, no SM3.  That is not a quirk of
 * this binding -- `openssl req -x509 -key sm2.key -sm3` fails the same way on
 * 1.1.1 with "pkey_ec_ctrl: invalid digest type" -- so defaulting such a key
 * to SM3 would turn signing into a hard failure on a key that has always
 * been signable, as ECDSA-with-SHA256.
 *
 * No version number is compared and nothing is allocated: the key's own type
 * is what X509_sign() dispatches on.  (An earlier attempt asked the ctrl
 * chain instead, driving a throwaway EVP_PKEY_CTX -- more machinery than the
 * question needs, and it had to pay for the answer.  The 248 bytes valgrind
 * reported around then turned out not to come from it: that leak was the
 * fetch marker in digest.c/cipher.c, see openssl_shared_ref_* below.  A
 * default-digest helper still has no business building a ctx.)
 */
#if defined(OPENSSL_SUPPORT_SM2)
static int
pkey_is_sm2_typed(const EVP_PKEY *pkey)
{
  return EVP_PKEY_id(pkey) == NID_sm2;
}
#endif

/* The digest a key signs with when the caller did not name one:
 *   EdDSA / ML-DSA / SLH-DSA / Falcon / keymgmt-only  -> NULL (hashes inside)
 *   SM2                                                -> SM3, when it is an SM2 key
 *   everything else                                    -> def_alg
 *
 * NULL is a valid answer here and not a failed lookup: the callers below
 * must not turn it into an argument error. */
const EVP_MD *
openssl_pkey_default_digest(EVP_PKEY *pkey, const char *def_alg)
{
  if (pkey != NULL) {
    if (evp_pkey_needs_null_digest(pkey)) return NULL;
#if defined(OPENSSL_SUPPORT_SM2)
    if (openssl_pkey_is_sm2(pkey) && pkey_is_sm2_typed(pkey)) return EVP_sm3();
#endif
  }
  return def_alg != NULL ? EVP_get_digestbyname(def_alg) : NULL;
}

/* get_digest() for the call sites where a key does the signing: no argument
 * means "whatever this key uses", an explicit one is honoured -- including
 * the literal "NULL"/"none" a PQC or EdDSA caller has to be able to write
 * down.  Returns NULL when no digest is to be used. */
const EVP_MD *
get_digest_for_pkey(lua_State *L, int idx, const char *def_alg, EVP_PKEY *pkey)
{
  if (lua_isnoneornil(L, idx))
    return openssl_pkey_default_digest(pkey, def_alg);

  if (lua_type(L, idx) == LUA_TSTRING && openssl_is_null_digest_name(lua_tostring(L, idx)))
    return NULL;

  return get_digest(L, idx, def_alg);
}

const EVP_CIPHER *
opt_cipher(lua_State *L, int idx, const char *alg)
{
  const EVP_CIPHER *cipher = NULL;

  switch (lua_type(L, idx)) {
  case LUA_TSTRING: {
    const char *name = lua_tostring(L, idx);

    cipher = EVP_get_cipherbyname(name);
#ifdef LUAOPENSSL_HAVE_CHACHA20_POLY1305_FUNC
    /* 1.1.x has the ChaCha20-Poly1305 cipher but never registers it under a
     * name, so the lookup above always fails there; see private.h. */
    if (cipher == NULL &&
        (strcasecmp(name, "chacha20-poly1305") == 0 || strcasecmp(name, "ChaCha20-Poly1305") == 0))
      cipher = EVP_chacha20_poly1305();
#endif
    break;
  }
  case LUA_TNUMBER:
    cipher = EVP_get_cipherbynid(lua_tointeger(L, idx));
    break;
  case LUA_TUSERDATA:
    if (auxiliar_getclassudata(L, "openssl.asn1_object", idx))
      cipher = EVP_get_cipherbyobj(CHECK_OBJECT(idx, ASN1_OBJECT, "openssl.asn1_object"));
    else if (auxiliar_getclassudata(L, "openssl.evp_cipher", idx))
      cipher = CHECK_OBJECT(idx, EVP_CIPHER, "openssl.evp_cipher");
    break;
  case LUA_TNONE:
  case LUA_TNIL:
    if (alg != NULL) cipher = EVP_get_cipherbyname(alg);
    break;
  }

  if (alg != NULL && cipher == NULL)
    luaL_argerror(L, idx, "must be a string, NID number or asn1_object identity cipher method");

  return cipher;
}

const EVP_CIPHER *
get_cipher(lua_State *L, int idx, const char *alg)
{
  const EVP_CIPHER *c = opt_cipher(L, idx, alg);
  if (c == NULL)
    luaL_argerror(L, idx, "must be a string, NID number or asn1_object identity cipher method");
  return c;
}

/* ---------------------------------------------------------------------------
 * "The algorithm is not here" contract (ROADMAP R-07)
 *
 * cipher.get() and digest.get() used to answer every failed lookup with
 * luaL_argerror("must be a string, NID number or asn1_object identity cipher
 * method").  When the argument was a perfectly good string that is never what
 * happened: the caller wrote a name and was told his argument had the wrong
 * type.  Four outcomes are now told apart:
 *
 *   present    -> the algorithm object
 *   absent     -> nil, message, "absent"   the object database knows the name
 *                 (OBJ_txt2nid() gives a NID) but this build has no
 *                 implementation: --no-rc5, a provider that is not loaded, or
 *                 the algorithm dropped upstream (Tongsuo removes RC2)
 *   misspelled -> nil, message, "unknown"  neither the library nor its object
 *                 database knows the name; a typo, or an algorithm from
 *                 another library
 *   wrong type -> luaL_argerror, unchanged: that one really is a type error
 *
 * The third return value is the stable code to branch on (a message is for
 * humans and changes wording); it is the same pair the tests assert and the
 * one ``openssl.features()`` answers for real, so a script can do
 *
 *   local c, err, why = cipher.get(name)
 *   if not c and why == "absent" then ... end
 *
 * Nothing here compares version numbers: the object database is asked.
 * ------------------------------------------------------------------------- */

/* Pushes nil, message, code; returns 3.  `is_cipher` picks the wording and the
 * cross-class hint.  Callers reach this only after the argument type was
 * accepted, so the switches cover exactly string, number and asn1_object. */
int
openssl_push_algorithm_missing(lua_State *L, int idx, int is_cipher)
{
  const char *what = is_cipher ? "cipher" : "digest";
  const char *other = is_cipher ? "digest" : "cipher";
  int         type = lua_type(L, idx);
  int         nid = NID_undef;
  int         known = 0;
  int         cross = 0;
  const char *sn = NULL;
  const char *shown = NULL;

  if (type == LUA_TSTRING) {
    shown = lua_tostring(L, idx);
    nid = OBJ_txt2nid(shown);
    /* OBJ_txt2nid() also takes a numeric OID, and then there is no short name
     * for it -- the NID is what makes it known here. */
    known = (nid != NID_undef);
  } else {
    if (type == LUA_TNUMBER)
      nid = (int)lua_tointeger(L, idx);
    else
      nid = OBJ_obj2nid(CHECK_OBJECT(idx, ASN1_OBJECT, "openssl.asn1_object"));
    if (nid != NID_undef) sn = OBJ_nid2sn(nid);
    /* a NID is only "known" when the object database can name it again;
     * cipher.get(99999) must not claim the build lacks NID 99999 */
    known = (sn != NULL);
    shown = sn;
  }
  if (nid != NID_undef && sn == NULL) sn = OBJ_nid2sn(nid);
  if (shown == NULL) shown = sn;

  /* Known, but as the other kind of algorithm: cipher.get(<sha256 NID>) */
  if (known)
    cross = is_cipher ? (EVP_get_digestbynid(nid) != NULL) : (EVP_get_cipherbynid(nid) != NULL);

  lua_pushnil(L);
  if (known && !cross) {
    /* known to the object database, no implementation in this build */
    if (sn != NULL && shown != NULL && strcmp(sn, shown) != 0)
      lua_pushfstring(L, "%s '%s' has no implementation in this build (NID %d, %s)",
                      what, shown, nid, sn);
    else if (shown != NULL)
      lua_pushfstring(L, "%s '%s' has no implementation in this build (NID %d)",
                      what, shown, nid);
    else
      lua_pushfstring(L, "%s NID %d has no implementation in this build", what, nid);
    lua_pushliteral(L, "absent");
  } else if (cross) {
    /* the NID resolves, but to the other kind of algorithm: not "absent",
     * there is nothing this build could add */
    lua_pushfstring(L, "%s '%s' is a %s, not a %s (NID %d)", what, shown, other, what, nid);
    lua_pushliteral(L, "unknown");
  } else {
    /* not in the object database either: this library cannot tell a typo
     * from an algorithm that was removed from its tables */
    if (type == LUA_TSTRING)
      lua_pushfstring(L, "unknown %s '%s'", what, lua_tostring(L, idx));
    else if (type == LUA_TNUMBER)
      lua_pushfstring(L, "unknown %s NID %d", what, (int)lua_tointeger(L, idx));
    else
      lua_pushfstring(L, "unknown %s (asn1 object without a %s algorithm)", what, what);
    lua_pushliteral(L, "unknown");
  }
  return 3;
}

/* Body shared by cipher.get() and digest.get(): look the argument up, and on
 * failure either complain about the type (a real programming error) or answer
 * the absent/unknown contract above. */
int
openssl_algorithm_get(lua_State *L, int is_cipher)
{
  const void *alg = is_cipher ? (const void *)opt_cipher(L, 1, NULL)
                              : (const void *)opt_digest(L, 1, NULL);
  int type;

  if (alg != NULL) {
    PUSH_OBJECT((void *)alg, is_cipher ? "openssl.evp_cipher" : "openssl.evp_digest");
    return 1;
  }

  type = lua_type(L, 1);
  if (type == LUA_TSTRING || type == LUA_TNUMBER)
    return openssl_push_algorithm_missing(L, 1, is_cipher);

  if (type == LUA_TUSERDATA &&
      (auxiliar_getclassudata(L, "openssl.asn1_object", 1) ||
       auxiliar_getclassudata(L, is_cipher ? "openssl.evp_cipher" : "openssl.evp_digest", 1)))
    return openssl_push_algorithm_missing(L, 1, is_cipher);

  /* nil, none, table, boolean, function, or a userdata of another class: the
   * argument is not an algorithm reference at all. */
  return luaL_argerror(L, 1, is_cipher
                       ? "must be a string, NID number or asn1_object identity cipher method"
                       : "must be a string, NID number or asn1_object identity digest method");
}

BIGNUM *
BN_get(lua_State *L, int i)
{
  BIGNUM *x = BN_new();
  switch (lua_type(L, i)) {
  case LUA_TNUMBER: {
    lua_Integer num = lua_tointeger(L, i);
    if (num < 0) {
      BN_set_word(x, -num);
      BN_set_negative(x, 1);
    } else {
      BN_set_word(x, num);
    }
    break;
  }
  case LUA_TSTRING: {
    const char *s = lua_tostring(L, i);
    if (s[0] == 'X' || s[0] == 'x')
      BN_hex2bn(&x, s + 1);
    else
      BN_dec2bn(&x, s);
    break;
  }
  case LUA_TUSERDATA:
    BN_copy(x, CHECK_OBJECT(i, BIGNUM, "openssl.bn"));
    break;
  case LUA_TNIL:
    BN_free(x);
    x = NULL;
    break;
  }
  return x;
}

void
openssl_add_method_or_alias(const OBJ_NAME *name, void *arg)
{
  lua_State *L = (lua_State *)arg;
  int        i = lua_rawlen(L, -1);
  lua_pushstring(L, name->name);
  lua_rawseti(L, -2, i + 1);
}

void
openssl_add_method(const OBJ_NAME *name, void *arg)
{
  if (name->alias == 0) {
    openssl_add_method_or_alias(name, arg);
  }
}

int
openssl_pushresult(lua_State *L, int result)
{
  if (result >= 1) {
    lua_pushboolean(L, 1);
    return 1;
  } else {
    unsigned long val = ERR_get_error();
    const char    *reason = val ? ERR_reason_error_string(val) : NULL;
    lua_pushnil(L);
    /* ERR_reason_error_string() may return NULL for error codes whose
     * reason table is not registered (e.g. provider errors). Pushing that
     * NULL would yield a second nil on the Lua side, so callers could no
     * longer tell a failed call from a nil result. Fall back to a generic
     * message while still exposing the error code. */
    lua_pushstring(L, reason ? reason : "UNKNOWN ERROR");
    if (val) {
      lua_pushinteger(L, val);
    } else {
      lua_pushnil(L);
    }
    return 3;
  }
}

static const char *hex_tab = "0123456789abcdef";

void
to_hex(const char *in, int length, char *out)
{
  int i;
  for (i = 0; i < length; i++) {
    out[i * 2] = hex_tab[(in[i] >> 4) & 0xF];
    out[i * 2 + 1] = hex_tab[(in[i]) & 0xF];
  }
  out[i * 2] = '\0';
}

int
openssl_push_bit_string_bitname(lua_State *L, const BIT_STRING_BITNAME *name)
{
  lua_newtable(L);
  lua_pushinteger(L, name->bitnum);
  lua_setfield(L, -2, "bitnum");
  lua_pushstring(L, name->lname);
  lua_setfield(L, -2, "lname");
  lua_pushstring(L, name->sname);
  lua_setfield(L, -2, "sname");
  return 1;
}

static const char *sPadding[] = {
  "pkcs1",
#ifdef RSA_SSLV23_PADDING
#if !defined(LIBRESSL_VERSION_NUMBER) || LIBRESSL_VERSION_NUMBER < 0x3020000fL
  "sslv23",
#endif
#endif
  "no",     "oaep", "x931", "pss", NULL,
};

static int iPadding[]
  = { RSA_PKCS1_PADDING,
#ifdef RSA_SSLV23_PADDING
#if !defined(LIBRESSL_VERSION_NUMBER) || LIBRESSL_VERSION_NUMBER < 0x3020000fL
      RSA_SSLV23_PADDING,
#endif
#endif
      RSA_NO_PADDING,     RSA_PKCS1_OAEP_PADDING, RSA_X931_PADDING, RSA_PKCS1_PSS_PADDING };

int
openssl_get_padding(lua_State *L, int idx, const char *defval)
{
  return auxiliar_checkoption(L, idx, defval, sPadding, iPadding);
}

size_t
posrelat(ptrdiff_t pos, size_t len)
{
  if (pos >= 0)
    return (size_t)pos;
  else if (0u - (size_t)pos > len)
    return 0;
  else
    return len - ((size_t)-pos) + 1;
}

static const char hex[]
  = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f' };
static const char bin[256] = {
  /*       0, 1, 2, 3, 4, 5, 6, 7, 8, 9, a, b, c, d, e, f */
  /* 00 */ 0, 0,  0,  0,  0,  0,  0,  0, 0, 0, 0, 0, 0, 0, 0, 0,
  /* 10 */ 0, 0,  0,  0,  0,  0,  0,  0, 0, 0, 0, 0, 0, 0, 0, 0,
  /* 20 */ 0, 0,  0,  0,  0,  0,  0,  0, 0, 0, 0, 0, 0, 0, 0, 0,
  /* 30 */ 0, 1,  2,  3,  4,  5,  6,  7, 8, 9, 0, 0, 0, 0, 0, 0,
  /* 40 */ 0, 10, 11, 12, 13, 14, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  /* 50 */ 0, 0,  0,  0,  0,  0,  0,  0, 0, 0, 0, 0, 0, 0, 0, 0,
  /* 60 */ 0, 10, 11, 12, 13, 14, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  /* 70 */ 0, 0,  0,  0,  0,  0,  0,  0, 0, 0, 0, 0, 0, 0, 0, 0,
  /* 80 */ 0, 0,  0,  0,  0,  0,  0,  0, 0, 0, 0, 0, 0, 0, 0, 0,
  /* 90 */ 0, 0,  0,  0,  0,  0,  0,  0, 0, 0, 0, 0, 0, 0, 0, 0,
  /* a0 */ 0, 0,  0,  0,  0,  0,  0,  0, 0, 0, 0, 0, 0, 0, 0, 0,
  /* b0 */ 0, 0,  0,  0,  0,  0,  0,  0, 0, 0, 0, 0, 0, 0, 0, 0,
  /* c0 */ 0, 0,  0,  0,  0,  0,  0,  0, 0, 0, 0, 0, 0, 0, 0, 0,
  /* d0 */ 0, 0,  0,  0,  0,  0,  0,  0, 0, 0, 0, 0, 0, 0, 0, 0,
  /* e0 */ 0, 0,  0,  0,  0,  0,  0,  0, 0, 0, 0, 0, 0, 0, 0, 0,
  /* f0 */ 0, 0,  0,  0,  0,  0,  0,  0, 0, 0, 0, 0, 0, 0, 0, 0,
};

int
hex2bin(const char *src, unsigned char *dst, int len)
{
  int i;
  if (len == 0) len = strlen(src);
  for (i = 0; i < len; i += 2) {
    unsigned char h = src[i];
    unsigned char l = src[i + 1];
    dst[i / 2] = bin[h] << 4 | bin[l];
  }
  return i / 2;
}
int
bin2hex(const unsigned char *src, char *dst, int len)
{
  int i;
  for (i = 0; i < len; i++) {
    unsigned char c = src[i];
    dst[i * 2] = hex[c >> 4];
    dst[i * 2 + 1] = hex[c & 0xf];
  }
  dst[i * 2] = '\0';
  return i * 2;
}
/* ---------------------------------------------------------------------------
 * Who owns a shared OpenSSL object, and how many of us there are
 *
 * EVP_MD_fetch() and EVP_CIPHER_fetch() hand back one reference the caller
 * owns -- and OpenSSL hands the *same object* to every caller that names the
 * same algorithm: fetch "SHA256" twice and the refcount is 2, not two
 * objects.  OSSL_PROVIDER_load() is the same deal: the second load of
 * "default" returns the provider that is already there, one count higher.
 * Each Lua handle owns one of those references, so each userdata's __gc has
 * to drop exactly one.  Anything else leaves a reference behind for good,
 * and a fetched EVP_MD is 248 bytes that no later call will ever release.
 *
 * The marker in the registry used to be a boolean keyed by the pointer.
 * That says "somebody owns this", which is not the question the __gc has to
 * answer -- it has to know whether *this* userdata's reference is still
 * owed.  The first __gc to run freed a reference and cleared the key; every
 * later __gc found nothing and did nothing.  So:
 *
 *   local a = digest.fetch('SHA256')
 *   local b = digest.fetch('SHA256')
 *   a, b = nil, nil
 *   collectgarbage()
 *
 * lost one EVP_MD (248 bytes, valgrind: definitely lost), and test/
 * fetchable.lua -- which fetches the same digest in every test -- was
 * enough to fail the Valgrind job on 3.5 and the Tongsuo one.
 *
 * A count is the whole fix.  It is still keyed by the pointer, so the
 * single-owner case costs exactly what it did before, and borrowed objects
 * (digest.get(), cipher.get(): never counted) still free nothing.
 *
 * Three classes use it: evp_digest and evp_cipher (fetch), and
 * openssl.provider (load/get/load_pqc -- plus unload(), which gives the
 * reference back itself so the __gc has nothing left to do).
 * ------------------------------------------------------------------------- */

#if (OPENSSL_VERSION_NUMBER >= 0x30000000L) && !defined(LIBRESSL_VERSION_NUMBER)
/* Push_object() of an object OpenSSL shares: one more owner to account for. */
void
openssl_shared_ref_up(lua_State *L, const void *object)
{
  int owners = 0;

  lua_rawgetp(L, LUA_REGISTRYINDEX, object);
  if (lua_isnumber(L, -1)) owners = (int)lua_tointeger(L, -1);
  lua_pop(L, 1);

  lua_pushinteger(L, owners + 1);
  lua_rawsetp(L, LUA_REGISTRYINDEX, object);
}

/* A userdata is going away: drop its reference.  Returns 1 when the object
 * must now be released (this userdata owned it), 0 when it was borrowed. */
int
openssl_shared_ref_down(lua_State *L, const void *object)
{
  int owners = 0;

  lua_rawgetp(L, LUA_REGISTRYINDEX, object);
  if (lua_isnumber(L, -1)) owners = (int)lua_tointeger(L, -1);
  lua_pop(L, 1);

  if (owners <= 0) return 0;

  if (owners == 1) {
    lua_pushnil(L);
    lua_rawsetp(L, LUA_REGISTRYINDEX, object);
  } else {
    lua_pushinteger(L, owners - 1);
    lua_rawsetp(L, LUA_REGISTRYINDEX, object);
  }

  return 1;
}
#endif

