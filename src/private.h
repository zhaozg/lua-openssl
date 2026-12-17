/* vim: set filetype=c : */

#ifndef OPENSSL_PRIVATE_H
#define OPENSSL_PRIVATE_H

#if defined(__cplusplus)
extern "C" {
#endif
#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>

/* Common */
#include <time.h>
#ifndef MAX_PATH
#define MAX_PATH 260
#endif

#include "auxiliar.h"
#include "subsidiar.h"

#if LUA_VERSION_NUM < 503
#include "compat-5.3.h"
#endif

#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
#include <openssl/provider.h>
/**
 * The keys returned from the functions EVP_PKEY_get0_RSA(), EVP_PKEY_get0_DSA(),
 * EVP_PKEY_get0_DH() and EVP_PKEY_get0_EC_KEY() were changed to have a "const"
 * return type in OpenSSL 3.0
 */
#define EVP_PKEY_GET0_CONST(type) (const type*)
#else
#include <openssl/evp.h>
#define EVP_PKEY_GET0_CONST(type) type*
#endif

typedef unsigned char byte;

#define MULTI_LINE_MACRO_BEGIN do {
#ifdef _MSC_VER
#define MULTI_LINE_MACRO_END  \
__pragma(warning(push))   \
__pragma(warning(disable:4127)) \
} while(0)      \
__pragma(warning(pop))
#else
#define MULTI_LINE_MACRO_END \
} while(0)
#endif

#ifdef WIN32
#define snprintf _snprintf
#ifndef strcasecmp
#define strcasecmp stricmp
#endif
#endif

#ifdef _MSC_VER
# ifndef inline
#  define inline __inline
# endif
#endif

#if defined(_AIX)
# ifndef inline
#  define inline __inline
# endif
#endif

#if defined(__STDC__) && !defined(__STDC_VERSION__)
#  define inline __inline
#endif


#define luaL_checktable(L, n) luaL_checktype(L, n, LUA_TTABLE)

#if LUA_VERSION_NUM >= 502
#ifndef lua_equal
#define lua_equal( L, a, b) lua_compare( L, a, b, LUA_OPEQ)
#endif
#ifndef lua_lessthan
#define lua_lessthan( L, a, b) lua_compare( L, a, b, LUA_OPLT)
#endif
#define luaG_registerlibfuncs( L, _funcs) luaL_setfuncs( L, _funcs, 0)
#endif

#if LUA_VERSION_NUM >= 503
#ifndef luaL_checkint
#define luaL_checkint(L,n) ((int)luaL_checkinteger(L, (n)))
#endif
#ifndef luaL_optint
#define luaL_optint(L,n,d) ((int)luaL_optinteger(L, (n), (d)))
#endif
#ifndef luaL_checklong
#define luaL_checklong(L,n) ((long)luaL_checkinteger(L, (n)))
#endif
#ifndef luaL_optlong
#define luaL_optlong(L,n,d) ((long)luaL_optinteger(L, (n), (d)))
#endif
#endif

#ifdef _WIN32
#define strcasecmp stricmp
#endif

#include "openssl.h"

#if OPENSSL_VERSION_NUMBER > 0x10100000L
#define CONSTIFY_OPENSSL const
#else
#define CONSTIFY_OPENSSL
#endif
#define CONSTIFY_X509_get0 CONSTIFY_OPENSSL

/*
 * OpenSSL 4.0 deprecated X509_cmp_time() in favour of ASN1_TIME_cmp_time_t(),
 * which does not exist before 1.1.0. Keep the version difference here so the
 * rest of the code can call OPENSSL_X509_cmp_time() unconditionally.
 */
#if OPENSSL_VERSION_NUMBER >= 0x40000000L && !defined(LIBRESSL_VERSION_NUMBER)
#define OPENSSL_X509_cmp_time(s, t) ASN1_TIME_cmp_time_t((s), *(t))
#else
#define OPENSSL_X509_cmp_time(s, t) X509_cmp_time((s), (t))
#endif

#define OPENSSLV_LESS(v) (OPENSSL_VERSION_NUMBER < v)

#define LIBRESSLV_LESS(v) \
  (defined(LIBRESSL_VERSION_NUMBER) && LIBRESSL_VERSION_NUMBER < v)

#define IS_LIBRESSL() (defined(LIBRESSL_VERSION_NUMBER))

/* ---------------------------------------------------------------------------
 * Build-time version vs runtime version
 *
 * OPENSSL_VERSION_NUMBER / OPENSSL_VERSION_TEXT / LIBRESSL_VERSION_NUMBER are
 * constants baked into the **headers**: they tell which headers this source was
 * compiled against, not which library is linked in at this very moment. The two
 * disagree more often than one expects:
 *
 *   - a distro upgraded libcrypto in place without rebuilding the module;
 *   - cross compilation: headers from the target sysroot, another runtime;
 *   - the same .so copied over to a different machine;
 *   - built against a vendor's headers but linked against the system library.
 *
 * So the division of labour has to stay clear:
 *
 *   #if OPENSSL_VERSION_NUMBER ...   -> picks the API signature / struct
 *                                       layout, i.e. what must be settled at
 *                                       compile time;
 *   ossl_rt_version_num() and friends -> reports what the loaded library can do.
 *
 * Counter-example (the way older code in this file was written): using
 * OPENSSL_VERSION_NUMBER to decide whether to call a function that only exists
 * at runtime. If the headers are newer than the library, the code links/calls a
 * symbol that is not there; if they are older, working features are skipped for
 * nothing.
 * ------------------------------------------------------------------------- */

/* Version number of the runtime library, encoded like OPENSSL_VERSION_NUMBER
 * (0xMNNFFPPS / 0xMNN00PP0).
 * Returns SSLeay() when both build-time and runtime are 1.0.x;
 * LibreSSL returns its LIBRESSL_VERSION_NUMBER instead (SSLeay() is the fixed
 * value 0x20000000L there, which would rank every LibreSSL release as ancient,
 * so it is unusable for comparisons). */
unsigned long ossl_rt_version_num(void);

/* Version text of the runtime library, e.g. "OpenSSL 3.6.5 29 Sep 2026" or
 * "LibreSSL 3.8.2". Never returns NULL. */
const char *ossl_rt_version_text(void);

/* 1 when the loaded library is LibreSSL, 0 otherwise. Decided from the runtime
 * text, so "built with OpenSSL headers, running on LibreSSL" is recognised as
 * well. */
int ossl_rt_is_libressl(void);

/* 1 when the runtime version >= v. v uses the OPENSSL_VERSION_NUMBER
 * encoding. */
int ossl_rt_version_ge(unsigned long v);

/* Pack major.minor.patch into the runtime library's own layout, for numeric
 * comparison. The layout differs across the 3.x boundary and for LibreSSL, see
 * the comments in compat.c. */
unsigned long long ossl_pack_version(unsigned int major, unsigned int minor, unsigned int patch);

/* Whether build-time and runtime version numbers agree (at major.minor level).
 * A mismatch means this .so was built against another set of headers, so
 * capability checks must follow the runtime library. */
int ossl_rt_matches_build(void);

/* ---------------------------------------------------------------------------
 * Support floor (ROADMAP R-05)
 *
 * README.md, section "Support floor", names the oldest library this module
 * still builds against:
 *
 *     OpenSSL >= 1.0.2      LibreSSL >= 3.3.6      Tongsuo >= 8.5.0
 *
 * The numbers live here, spelled once, and are enforced twice: the #error below
 * catches headers that are too old, and test/0.version.lua checks the library
 * that is actually *loaded* (the only place where "old headers, older runtime"
 * can be seen).  openssl.version() reports the same pair as info.floor /
 * info.floor_text, so a caller can print the requirement this build carries.
 *
 * Tongsuo needs no entry: it is an OpenSSL 3.5 fork and meets the OpenSSL floor
 * by version number.  Its own floor is a policy number, not a code one -- the
 * Tongsuo version is not in the library (ROADMAP R-06) -- so the tongsuo.yml
 * matrix is what holds it, at 8.5.0, the oldest release whose SM2/SM3/SM4
 * surface this binding targets.
 * ------------------------------------------------------------------------- */
#if defined(LIBRESSL_VERSION_NUMBER)
# define LUAOPENSSL_FLOOR_MAJOR 3
# define LUAOPENSSL_FLOOR_MINOR 3
# define LUAOPENSSL_FLOOR_PATCH 6
# define LUAOPENSSL_FLOOR_TEXT  "LibreSSL 3.3.6"
#else
# define LUAOPENSSL_FLOOR_MAJOR 1
# define LUAOPENSSL_FLOOR_MINOR 0
# define LUAOPENSSL_FLOOR_PATCH 2
# define LUAOPENSSL_FLOOR_TEXT  "OpenSSL 1.0.2"
#endif

#if defined(LIBRESSL_VERSION_NUMBER)
# if LIBRESSL_VERSION_NUMBER < 0x3030600fL
#  error "lua-openssl requires LibreSSL >= 3.3.6 (README.md, Support floor)"
# endif
#elif OPENSSL_VERSION_NUMBER < 0x10002000L
# error "lua-openssl requires OpenSSL >= 1.0.2 (README.md, Support floor)"
#endif

/* ---------------------------------------------------------------------------
 * Tongsuo detection (ROADMAP R-06)
 *
 * Tongsuo answers OpenSSL_version(OPENSSL_VERSION) with the upstream text
 * ("OpenSSL 3.5.4 30 Sep 2026") and OpenSSL_version_num() with the upstream
 * number, so no version question can identify it.  What it does add is one
 * more OpenSSL_version() info type, TONGSUO_VERSION, whose value is
 * "Tongsuo 8.5.0".  Every other implementation answers that type with
 * "not available" (checked on 1.1.1, 3.0, 3.5, 4.0 and LibreSSL 4.3), which
 * makes it a probe that is safe to run anywhere instead of a version guess.
 *
 * An algorithm heuristic ("SM2, SM3, SM4 present, RC2 gone") was tried and
 * rejected: stock OpenSSL ships SM2/SM3/SM4 as well, and a 1.1.1 or 1.0.2
 * built with no-rc2 answers exactly like Tongsuo does -- both were seen in
 * this tree own builds.
 *
 * Upstream headers do not name the info type, so the literal number is used
 * there.  OpenSSL_version(int) itself arrived in 1.1.0 (1.0.x only has
 * SSLeay_version()) and 1.0.x can never be Tongsuo, hence the capability
 * macro below rather than a version comparison in compat.c.
 * ------------------------------------------------------------------------- */
#if OPENSSL_VERSION_NUMBER >= 0x10100000L || defined(LIBRESSL_VERSION_NUMBER)
#define LUAOPENSSL_HAVE_OPENSSL_VERSION_INFO 1
#endif

#if defined(TONGSUO_VERSION)
#define LUAOPENSSL_TONGSUO_INFO_TYPE TONGSUO_VERSION
#else
#define LUAOPENSSL_TONGSUO_INFO_TYPE 11
#endif

/* "Tongsuo 8.5.0" when the loaded library is Tongsuo, NULL otherwise. */
const char *ossl_rt_tongsuo_text(void);

/* 1 when the loaded library is Tongsuo, 0 otherwise. */
int ossl_rt_is_tongsuo(void);

/* ---------------------------------------------------------------------------
 * Runtime algorithm probes (ROADMAP R-06)
 *
 * Each one asks the library -- EVP_get_cipherbyname(), EVP_get_digestbyname(),
 * OBJ_txt2nid() -- instead of comparing version numbers, so a build configured
 * with no-rc2 (or a cipher only an engine provides) is described correctly.
 * None of them pushes to the error queue on a miss: checked on 1.0.2, 1.1.1,
 * 3.x, 4.0, LibreSSL 4.3 and Tongsuo.  They are what openssl.features()
 * reports.
 * ------------------------------------------------------------------------- */
int ossl_rt_has_cipher(const char *name); /* EVP_get_cipherbyname(name) != NULL */
int ossl_rt_has_digest(const char *name); /* EVP_get_digestbyname(name) != NULL */
int ossl_rt_has_object(const char *name); /* OBJ_txt2nid(name) != NID_undef   */

#if OPENSSL_VERSION_NUMBER >= 0x1010100FL && !defined(OPENSSL_NO_EC) \
  && !defined(LIBRESSL_VERSION_NUMBER)
#define OPENSSL_SUPPORT_SM2
#endif

/* EVP_CTRL_{GET,SET}_RC2_KEY_BITS only make sense where RC2 exists. Checking
 * both the feature macro and the constant itself: a stock `no-rc2` OpenSSL
 * still ships the values in evp.h, whereas Tongsuo drops the cipher together
 * with the two ctrl values, so the constant's presence is the only signal
 * that holds for every implementation. */
#if !defined(OPENSSL_NO_RC2) && defined(EVP_CTRL_GET_RC2_KEY_BITS) \
  && defined(EVP_CTRL_SET_RC2_KEY_BITS)
#define LUAOPENSSL_HAVE_RC2_CTRL
#endif

/* EVP_PKEY_encapsulate() / EVP_PKEY_decapsulate() (KEM, OpenSSL 3.0+).
 * Probed through the operation mask constants that were added together with
 * the API, not through OPENSSL_VERSION_NUMBER: the header decides, so a
 * rebuild against headers that dropped or renamed the API needs no change
 * here.  LibreSSL has no KEM API at all and defines neither constant.
 * src/pkey/kem.c compiles behind this and reports "not available in this
 * build" when the macro is absent. */
#if defined(EVP_PKEY_OP_ENCAPSULATE) && defined(EVP_PKEY_OP_DECAPSULATE)
#define LUAOPENSSL_HAVE_EVP_KEM 1
#endif

/* EVP_PKEY_get0_type_name() -- the name a keymgmt-only key answers to.
 *
 * Since 3.0 a key can exist as keymgmt data alone, with no legacy
 * EVP_PKEY_ASN1_METHOD behind it: a private key read back from DER/PEM is the
 * usual case, and then EVP_PKEY_id() answers -1, so no NID lookup (our
 * standard_name2type table, OBJ_nid2sn, OBJ_nid2ln) can name the algorithm.
 * EVP_PKEY_get0_type_name() returns the keymgmt name instead -- "ML-DSA-44",
 * "ML-KEM-768" -- which is exactly the spelling pkey.new() takes and
 * pkey.pqc_names lists, so parse().type reads the same before and after an
 * export/read round trip.  ossl_pkey_type_name() in compat.c is the single
 * entry point; there is no header macro naming this function, so the version
 * number decides here for the same reason as the FIPS block above.
 * LibreSSL has neither keymgmt nor the function (checked on 4.3). */
#if OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined(LIBRESSL_VERSION_NUMBER)
#define LUAOPENSSL_HAVE_EVP_PKEY_TYPE_NAME 1
#endif

/* Keymgmt name of the key, or NULL when this build cannot tell (below 3.0, or a
 * legacy-only key with no keymgmt behind it).  Does not touch the error queue.
 * Callers fall back to the NID tables on NULL. */
const char *ossl_pkey_type_name(const EVP_PKEY *pkey);

/* FIPS mode.
 * Below 3.0 the process-wide switch is FIPS_mode() / FIPS_mode_set().  OpenSSL
 * 3.0 removed both and expects the caller to select the fips property through
 * the default property query instead (EVP_default_properties_*).  LibreSSL has
 * no FIPS mode at all.  ossl_fips_mode_get() / ossl_fips_mode_set() in
 * compat.c present one interface to openssl.c, which therefore contains no
 * conditional compilation.  There is no header macro naming the 3.x API, so
 * the version number decides here -- the one place where that is allowed. */
#if OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined(LIBRESSL_VERSION_NUMBER)
#define LUAOPENSSL_HAVE_EVP_FIPS_PROPERTY 1
#endif

/* 1 when FIPS mode is on, 0 when it is off. */
int ossl_fips_mode_get(void);

/* Turn FIPS mode on (on != 0) or off.  Returns 1 on success, 0 on failure with
 * the reason in the OpenSSL error queue, -1 when this OpenSSL build has no
 * FIPS mode to toggle. */
int ossl_fips_mode_set(int on);

/* EdDSA / XEC keys (ED25519, ED448, X25519, X448) below OpenSSL 3.0.
 *
 * OpenSSL 1.1.1 added these key types together with
 * EVP_PKEY_get_raw_private_key(), which is the only way before 3.0 to ask
 * whether such a key carries a private part: the EVP_PKEY_get0_RSA/DSA/DH/EC
 * family that openssl_pkey_is_private() uses has no case for them.  Because
 * that function answered 0 for a freshly generated ED25519 key, pkey:export()
 * on 1.1.x wrote the *public* key for an EdDSA/XEC private key (ROADMAP R-14).
 *
 * LibreSSL ships no EdDSA key types at all, and 1.0.x predates both the key
 * types and the function, so neither defines this. */
#if OPENSSL_VERSION_NUMBER >= 0x10101000L && OPENSSL_VERSION_NUMBER < 0x30000000L && \
    !defined(LIBRESSL_VERSION_NUMBER)
#define LUAOPENSSL_HAVE_RAWPKEY 1
#endif

/* ChaCha20-Poly1305 reached through its constructor function.
 *
 * OpenSSL 3.0 registers "ChaCha20-Poly1305" in the EVP name table, so
 * EVP_get_cipherbyname()/cipher.get() find it.  1.1.1 ships the cipher --
 * EVP_chacha20_poly1305() -- but never registers it under any name, and its
 * NID table maps NID_chacha20_poly1305 to nothing, so the only way to get the
 * EVP_CIPHER there is the function itself.  Without this fallback
 * cipher.get("chacha20-poly1305") raises on 1.1.x and the whole AEAD code path
 * is unreachable from Lua.  opt_cipher() in misc.c uses it for that one name.
 * 1.0.x and LibreSSL need nothing here: 1.0.x has no AEAD ChaCha20, and
 * LibreSSL resolves the name through EVP_get_cipherbyname() as usual. */
#if OPENSSL_VERSION_NUMBER >= 0x10100000L && OPENSSL_VERSION_NUMBER < 0x30000000L && \
    !defined(LIBRESSL_VERSION_NUMBER) && !defined(OPENSSL_NO_CHACHA) &&            \
    !defined(OPENSSL_NO_POLY1305)
#define LUAOPENSSL_HAVE_CHACHA20_POLY1305_FUNC 1
#endif

#define PUSH_BN(x)                                      \
  *(void **)(lua_newuserdata(L, sizeof(void *))) = (x); \
  luaL_getmetatable(L,"openssl.bn");                    \
  lua_setmetatable(L,-2)

#if OPENSSL_VERSION_NUMBER < 0x10101000L || defined(LIBRESSL_VERSION_NUMBER)
#define EC_POINT_set_affine_coordinates EC_POINT_set_affine_coordinates_GFp
#define EC_POINT_get_affine_coordinates EC_POINT_get_affine_coordinates_GFp
#define EC_GROUP_get_curve EC_GROUP_get_curve_GFp
#endif

#if OPENSSL_VERSION_NUMBER < 0x10100000L || defined(LIBRESSL_VERSION_NUMBER)
int BN_bn2binpad(const BIGNUM *a, unsigned char *to, int tolen);

int BIO_up_ref(BIO *b);
int X509_up_ref(X509 *x);
int X509_STORE_up_ref(X509_STORE *s);
int EVP_PKEY_up_ref(EVP_PKEY *pkey);

#include <openssl/ssl.h>
int SSL_up_ref(SSL *s);
int SSL_CTX_up_ref(SSL_CTX *ctx);
int SSL_SESSION_up_ref(SSL_SESSION *s);

#if LIBRESSLV_LESS(0x4020000FL) || !defined(LIBRESSL_VERSION_NUMBER)
DH *EVP_PKEY_get0_DH(EVP_PKEY_GET0_CONST(EVP_PKEY) pkey);
#endif

int DH_bits(const DH *dh);
void DH_get0_key(const DH *dh,
                 const BIGNUM **pub_key, const BIGNUM **priv_key);
int DH_set0_key(DH *dh, BIGNUM *pub_key, BIGNUM *priv_key);
void DH_get0_pqg(const DH *dh,
                 const BIGNUM **p, const BIGNUM **q, const BIGNUM **g);
int DH_set0_pqg(DH *dh, BIGNUM *p, BIGNUM *q, BIGNUM *g);
void DSA_get0_pqg(const DSA *dsa,
                  const BIGNUM **p, const BIGNUM **q, const BIGNUM **g);

#if LIBRESSLV_LESS(0x4020000FL) || !defined(LIBRESSL_VERSION_NUMBER)
EC_KEY *EVP_PKEY_get0_EC_KEY(EVP_PKEY_GET0_CONST(EVP_PKEY) pkey);
#endif

void ECDSA_SIG_get0(const ECDSA_SIG *sig,
                    const BIGNUM **pr, const BIGNUM **ps);
int ECDSA_SIG_set0(ECDSA_SIG *sig, BIGNUM *r, BIGNUM *s);
int RSA_bits(const RSA *r);
void RSA_get0_key(const RSA *r,
                  const BIGNUM **n, const BIGNUM **e, const BIGNUM **d);
int RSA_set0_key(RSA *r, BIGNUM *n, BIGNUM *e, BIGNUM *d);
int RSA_set0_factors(RSA *r, BIGNUM *p, BIGNUM *q);
int RSA_set0_crt_params(RSA *r, BIGNUM *dmp1, BIGNUM *dmq1, BIGNUM *iqmp);
void RSA_get0_factors(const RSA *r, const BIGNUM **p, const BIGNUM **q);
void RSA_get0_crt_params(const RSA *r, const BIGNUM **dmp1, const BIGNUM **dmq1, const BIGNUM **iqmp);

#if LIBRESSLV_LESS(0x4020000FL) || !defined(LIBRESSL_VERSION_NUMBER)
RSA *EVP_PKEY_get0_RSA(EVP_PKEY_GET0_CONST(EVP_PKEY) pkey);
DSA *EVP_PKEY_get0_DSA(EVP_PKEY_GET0_CONST(EVP_PKEY) pkey);
#endif

int DSA_bits(const DSA *dsa);
void DSA_get0_key(const DSA *d,
                  const BIGNUM **pub_key, const BIGNUM **priv_key);
int DSA_set0_key(DSA *d, BIGNUM *pub_key, BIGNUM *priv_key);
void DSA_get0_pqg(const DSA *d,
                  const BIGNUM **p, const BIGNUM **q, const BIGNUM **g);
int DSA_set0_pqg(DSA *d, BIGNUM *p, BIGNUM *q, BIGNUM *g);

HMAC_CTX *HMAC_CTX_new(void);
void HMAC_CTX_free(HMAC_CTX *ctx);

int EVP_CIPHER_CTX_reset(EVP_CIPHER_CTX *ctx);

EVP_MD_CTX *EVP_MD_CTX_new(void);
int EVP_MD_CTX_reset(EVP_MD_CTX *ctx);
void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
void X509_REQ_get0_signature(const X509_REQ *req, const ASN1_BIT_STRING **psig,
                             const X509_ALGOR **palg);
X509_PUBKEY *X509_REQ_get_X509_PUBKEY(X509_REQ *req);
int X509_PUBKEY_get0_param(ASN1_OBJECT **ppkalg,
                           const unsigned char **pk, int *ppklen,
                           X509_ALGOR **pa, X509_PUBKEY *pub);
const ASN1_INTEGER *X509_get0_serialNumber(const X509 *a);
const STACK_OF(X509_EXTENSION) *X509_get0_extensions(const X509 *x);
int i2d_re_X509_REQ_tbs(X509_REQ *req, unsigned char **pp);
const ASN1_INTEGER *X509_REVOKED_get0_serialNumber(const X509_REVOKED *x);
int X509_REVOKED_set_revocationDate(X509_REVOKED *x, ASN1_TIME *tm);
const ASN1_TIME *X509_REVOKED_get0_revocationDate(const X509_REVOKED *x);
const STACK_OF(X509_EXTENSION) *X509_REVOKED_get0_extensions(const X509_REVOKED *r);
const STACK_OF(X509_EXTENSION) *X509_CRL_get0_extensions(const X509_CRL *crl);

void X509_CRL_get0_signature(const X509_CRL *crl, const ASN1_BIT_STRING **psig,
                             const X509_ALGOR **palg);

const ASN1_INTEGER *TS_STATUS_INFO_get0_status(const TS_STATUS_INFO *a);
const STACK_OF(ASN1_UTF8STRING) *TS_STATUS_INFO_get0_text(const TS_STATUS_INFO *a);
const ASN1_BIT_STRING *TS_STATUS_INFO_get0_failure_info(const TS_STATUS_INFO *a);


int TS_VERIFY_CTX_add_flags(TS_VERIFY_CTX *ctx, int f);
int TS_VERIFY_CTX_set_flags(TS_VERIFY_CTX *ctx, int f);
BIO *TS_VERIFY_CTX_set_data(TS_VERIFY_CTX *ctx, BIO *b);
X509_STORE *TS_VERIFY_CTX_set_store(TS_VERIFY_CTX *ctx, X509_STORE *s);
STACK_OF(X509) *TS_VERIFY_CTS_set_certs(TS_VERIFY_CTX *ctx,
                                        STACK_OF(X509) *certs);
unsigned char *TS_VERIFY_CTX_set_imprint(TS_VERIFY_CTX *ctx,
    unsigned char *hexstr,
    long len);

#if defined(LIBRESSL_VERSION_NUMBER)
int i2d_re_X509_tbs(X509 *x, unsigned char **pp);
#endif

const unsigned char *ASN1_STRING_get0_data(const ASN1_STRING *x);
const ASN1_TIME *X509_CRL_get0_lastUpdate(const X509_CRL *crl);
const ASN1_TIME *X509_CRL_get0_nextUpdate(const X509_CRL *crl);

const OCSP_CERTID *OCSP_SINGLERESP_get0_id(const OCSP_SINGLERESP *x);

const ASN1_GENERALIZEDTIME *OCSP_resp_get0_produced_at(const OCSP_BASICRESP* bs);
const STACK_OF(X509) *OCSP_resp_get0_certs(const OCSP_BASICRESP *bs);
int OCSP_resp_get0_id(const OCSP_BASICRESP *bs,
                      const ASN1_OCTET_STRING **pid,
                      const X509_NAME **pname);

const ASN1_OCTET_STRING *OCSP_resp_get0_signature(const OCSP_BASICRESP *bs);
const X509_ALGOR *OCSP_resp_get0_tbs_sigalg(const OCSP_BASICRESP *bs);

#endif /* < 1.1.0 */

/* EVP_PKEY_dup was introduced in OpenSSL 3.0. Provide fallback for older versions. */
#if OPENSSL_VERSION_NUMBER < 0x30000000L || defined(LIBRESSL_VERSION_NUMBER)
EVP_PKEY *EVP_PKEY_dup(EVP_PKEY *pkey);
#endif


#define AUXILIAR_SETOBJECT(L, cval, ltype, idx, lvar) \
  do {                                                \
  int n = (idx < 0)?idx-1:idx;                        \
  PUSH_OBJECT(cval,ltype);                            \
  lua_setfield(L, n, lvar);                           \
  } while(0)


#define OPENSSL_PKEY_GET_BN(bn, _name)    \
  if (bn != NULL) {                       \
  BIGNUM* b = BN_dup(bn);                 \
  PUSH_OBJECT(b,"openssl.bn");            \
  lua_setfield(L,-2,#_name);              \
  }

#define OPENSSL_PKEY_SET_BN(n, _type, _name)  {             \
  lua_getfield(L,n,#_name);                                 \
  if(lua_isstring(L,-1)) {                                  \
  size_t l = 0;                                             \
  const char* bn = luaL_checklstring(L,-1,&l);              \
  if(_type->_name==NULL)  _type->_name = BN_new();          \
  BN_bin2bn((const unsigned char *)bn,l,_type->_name);      \
  }else if(auxiliar_getclassudata(L,"openssl.bn",-1)) {           \
  const BIGNUM* bn = CHECK_OBJECT(-1,BIGNUM,"openssl.bn");  \
  if(_type->_name==NULL)  _type->_name = BN_new();          \
  BN_copy(_type->_name, bn);                                \
  }else if(!lua_isnil(L,-1))                                \
  luaL_error(L,"arg #%d must have \"%s\" field string or openssl.bn",n,#_name);   \
  lua_pop(L,1);                                             \
}

#if defined(LIBRESSL_VERSION_NUMBER) && LIBRESSL_VERSION_NUMBER >= 0x30900000L
#if !defined(OPENSSL_NO_CRYPTO_MDEBUG)
#define OPENSSL_NO_CRYPTO_MDEBUG
#endif
#endif

size_t posrelat(ptrdiff_t pos, size_t len);
int hex2bin(const char * src, unsigned char *dst, int len);
int bin2hex(const unsigned char * src, char *dst, int len);

enum
{
  FORMAT_AUTO = 0,
  FORMAT_DER,
  FORMAT_PEM,
  FORMAT_SMIME,
  FORMAT_NUM
};

extern const char* format[];

BIO* load_bio_object(lua_State* L, int idx);
int  bio_is_der(BIO* bio);
const EVP_MD* opt_digest(lua_State* L, int idx, const char* def_alg);
const EVP_MD* get_digest(lua_State* L, int idx, const char* def_alg);
/* ---- "which digest does this key want?" -- see the long comment in misc.c ----
 *
 * evp_pkey_needs_null_digest() and evp_pkey_is_pqc_sig() live in pkey/core.c,
 * openssl_pkey_is_sm2() in pkey.c.  They were declared in pkey/pkey.h, which
 * only the pkey module includes; the X.509 family needs them too, so the
 * declarations moved here and pkey/pkey.h points at this block. */
int evp_pkey_is_pqc_sig(EVP_PKEY* pkey);
int evp_pkey_needs_null_digest(EVP_PKEY* pkey);
#if defined(OPENSSL_SUPPORT_SM2)
int openssl_pkey_is_sm2(const EVP_PKEY* pkey);
#endif
/* src/misc.c: the digest to sign with when the caller named none (NULL when
 * the key hashes internally, SM3 for SM2, def_alg otherwise), and the
 * Lua-facing picker that also honours an explicit "NULL"/"none". */
const EVP_MD* openssl_pkey_default_digest(EVP_PKEY* pkey, const char* def_alg);
const EVP_MD* get_digest_for_pkey(lua_State* L, int idx, const char* def_alg, EVP_PKEY* pkey);
const EVP_CIPHER* opt_cipher(lua_State* L, int idx, const char* def_alg);
const EVP_CIPHER* get_cipher(lua_State* L, int idx, const char* def_alg);
/* cipher.get()/digest.get(): the argument was accepted but the algorithm is
 * not in this build -- pushes nil, message, "absent"|"unknown" (ROADMAP R-07). */
int openssl_push_algorithm_missing(lua_State*L, int idx, int is_cipher);
/* src/misc.c: one owning reference per handle, counted by object.  OpenSSL
 * hands the same EVP_MD/EVP_CIPHER/OSSL_PROVIDER to every caller that asks
 * for the same thing, so N handles need N releases -- see the block at the
 * end of misc.c.  up() after push_object() in the fetch/load path, down() in
 * the __gc (and in provider:unload(), so unload() then __gc is one unload):
 * down() answers whether this userdata still owes a release, 0 when the
 * object was borrowed or already given back. */
#if (OPENSSL_VERSION_NUMBER >= 0x30000000L) && !defined(LIBRESSL_VERSION_NUMBER)
void openssl_shared_ref_up(lua_State* L, const void* object);
int openssl_shared_ref_down(lua_State* L, const void* object);
#endif
/* body shared by cipher.get() and digest.get(); is_cipher picks the lookup */
int openssl_algorithm_get(lua_State*L, int is_cipher);
BIGNUM *BN_get(lua_State *L, int i);
int openssl_engine(lua_State *L);
int openssl_pkey_is_private(EVP_PKEY* pkey);

void to_hex(const char* in, int length, char* out);

int openssl_push_asn1type(lua_State* L, const ASN1_TYPE* type);
int openssl_push_asn1object(lua_State* L, const ASN1_OBJECT* obj);
int openssl_push_asn1(lua_State* L, const ASN1_STRING* string, int type);
int openssl_push_general_name(lua_State*L, const GENERAL_NAME* name);
int openssl_push_asn1integer_as_bn(lua_State *L, const ASN1_INTEGER* ai);

int openssl_push_x509_signature(lua_State *L, const X509_ALGOR *alg, const ASN1_STRING *sig, int i);

#define PUSH_ASN1_TIME(L, tm)             openssl_push_asn1(L, (ASN1_STRING*)(tm), V_ASN1_UTCTIME)
#define PUSH_ASN1_INTEGER(L, i)           openssl_push_asn1(L, (ASN1_STRING*)(i),  V_ASN1_INTEGER)
#define PUSH_ASN1_OCTET_STRING(L, s)      openssl_push_asn1(L, (ASN1_STRING*)(s),  V_ASN1_OCTET_STRING)
#define PUSH_ASN1_STRING(L, s)            openssl_push_asn1(L, (ASN1_STRING*)(s),  V_ASN1_UNDEF)

int openssl_push_xname_asobject(lua_State*L, const X509_NAME* xname);
int openssl_push_bit_string_bitname(lua_State* L, const BIT_STRING_BITNAME* name);

ASN1_OBJECT* openssl_get_asn1object(lua_State*L, int idx, int retnil);
EC_GROUP* openssl_get_ec_group(lua_State* L, int ec_name_idx, int param_enc_idx,
                               int conv_form_idx);


/* ec_util.c */
int openssl_to_group_asn1_flag(lua_State *L, int i, const char *defval);
int openssl_push_group_asn1_flag(lua_State *L, int flag);
point_conversion_form_t openssl_to_point_conversion_form(lua_State *L, int i, const char *defval);
int openssl_push_point_conversion_form(lua_State *L, point_conversion_form_t form);

/* point.c affine_coordinates */
int openssl_point_affine_coordinates(lua_State *L);

int openssl_get_padding(lua_State *L, int idx, const char *defval);

int openssl_register_xname(lua_State*L);
int openssl_register_xattribute(lua_State*L);
int openssl_register_xextension(lua_State*L);
int openssl_register_xstore(lua_State*L);
int openssl_register_xalgor(lua_State*L);

int openssl_pushresult(lua_State*L, int result);

int openssl_newvalue(lua_State*L, const void*p);
int openssl_freevalue(lua_State*L, const void*p);
int openssl_valueset(lua_State*L, const void*p, const char*field);
int openssl_valueget(lua_State*L, const void*p, const char*field);
int openssl_valueseti(lua_State*L, const void*p, int i);
int openssl_valuegeti(lua_State*L, const void*p, int i);
int openssl_valuesetp(lua_State*L, const void*p, const void*d);
int openssl_valuegetp(lua_State*L, const void*p, const void*d);

int openssl_verify_cb(int preverify_ok, X509_STORE_CTX *xctx);
int openssl_cert_verify_cb(X509_STORE_CTX *xctx, void* u);
void openssl_xstore_free(X509_STORE* ctx);

STACK_OF(X509)* openssl_sk_x509_fromtable(lua_State *L, int idx);
int openssl_sk_x509_totable(lua_State *L, const STACK_OF(X509)* sk);
STACK_OF(X509_CRL)* openssl_sk_x509_crl_fromtable(lua_State *L, int idx);
int openssl_sk_x509_crl_totable(lua_State *L, const STACK_OF(X509_CRL)* sk);
STACK_OF(X509_EXTENSION)* openssl_sk_x509_extension_fromtable(lua_State *L, int idx);
int openssl_sk_x509_extension_totable(lua_State *L, const STACK_OF(X509_EXTENSION)* sk);
int openssl_sk_x509_algor_totable(lua_State *L, const STACK_OF(X509_ALGOR)* sk);
int openssl_sk_x509_name_totable(lua_State *L, const STACK_OF(X509_NAME)* sk);
int openssl_sk_x509_attribute_totable(lua_State *L, const STACK_OF(X509_ATTRIBUTE)* sk);

X509_ATTRIBUTE* openssl_new_xattribute(lua_State*L, X509_ATTRIBUTE** a, int idx);

void openssl_add_method_or_alias(const OBJ_NAME *name, void *arg) ;
void openssl_add_method(const OBJ_NAME *name, void *arg);

#define CHECK_OBJECT(n,type,name) *(type**)auxiliar_checkclass(L,name,n)
#define CHECK_GROUP(n,type,name)  *(type**)auxiliar_checkgroup(L,name,n)

static inline void* openssl_getclass(lua_State *L, const char* name, int idx)
{
  void **p = (void**)auxiliar_getclassudata(L, name, idx);
  return p!=NULL ? *p : NULL;
}

static inline void* openssl_getgroup(lua_State *L, const char* name, int idx)
{
  void **p = (void**)auxiliar_getgroupudata(L, name, idx);
  return p!=NULL ? *p : NULL;
}

#define GET_OBJECT(n,type,name) ((type*)openssl_getclass(L,name,n))
#define GET_GROUP(n,type,name)  ((type*)openssl_getgroup(L,name,n))

#define PUSH_OBJECT(o, tname)                                   \
  MULTI_LINE_MACRO_BEGIN                                        \
  if(o) {                                                       \
  *(void **)(lua_newuserdata(L, sizeof(void *))) = (void*)(o);  \
  auxiliar_setclass(L,tname,-1);                                \
  } else lua_pushnil(L);                                        \
  MULTI_LINE_MACRO_END

#define FREE_OBJECT(i)  (*(void**)lua_touserdata(L, i) = NULL)

int openssl_register_lhash(lua_State* L);
int openssl_register_engine(lua_State* L);

lua_State *openssl_mainthread(lua_State *L);

#ifdef HAVE_USER_CUSTOME
#include HAVE_USER_CUSTOME
#endif

#if defined(OPENSSL_SUPPORT_SM2)
#ifndef SM2_DEFAULT_USERID
#  define SM2_DEFAULT_USERID "1234567812345678"
#endif
#endif

#if OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined(LIBRESSL_VERSION_NUMBER)
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/param_build.h>

int openssl_pushparams(lua_State *L, const OSSL_PARAM* params);
OSSL_PARAM* openssl_toparams(lua_State *L, int idx);

EVP_PKEY* openssl_new_pkey_rsa_with(const BIGNUM *n,
                                    const BIGNUM *e,
                                    const BIGNUM *d,
                                    const BIGNUM *p,
                                    const BIGNUM *q,
                                    const BIGNUM *dmp1,
                                    const BIGNUM *dmq1,
                                    const BIGNUM *iqmp);

EVP_PKEY* openssl_new_pkey_dsa_with(const BIGNUM *p,
                                 const BIGNUM *q,
                                 const BIGNUM *g,
                                 const BIGNUM *pub_key,
                                 const BIGNUM *priv_key);

EVP_PKEY* openssl_new_pkey_dh_with(const BIGNUM *p,
                                   const BIGNUM *q,
                                   const BIGNUM *g,
                                   const BIGNUM *pub_key,
                                   const BIGNUM *priv_key);

EVP_PKEY* openssl_new_pkey_ec_with(const EC_GROUP *group,
                                   const BIGNUM *x,
                                   const BIGNUM *y,
                                   const BIGNUM *d);
#endif

#if defined(__cplusplus)
}
#endif

#endif /* OPENSSL_PRIVATE_H */
