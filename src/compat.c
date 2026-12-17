/***
compat module for OpenSSL version compatibility

This module provides compatibility functions for different versions
of OpenSSL, ensuring that lua-openssl works across multiple OpenSSL
versions by providing missing functions for older versions.

@module compat
@usage
  -- Internal compatibility module
*/
#include "openssl.h"
#include "private.h"

#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>

#include <openssl/evp.h>
#include <openssl/objects.h>

#include <stdio.h>
#include <string.h>

/* ---------------------------------------------------------------------------
 * Runtime version probing
 *
 * Kept outside the #if blocks below, so it is compiled in for every OpenSSL /
 * LibreSSL version. See "Build-time version vs runtime version" in private.h
 * for how the two are meant to be used.
 * ------------------------------------------------------------------------- */

/* Pull the version number out of a string such as "LibreSSL 3.8.2" and encode
 * it in the legacy 0xMNNFFPPS layout (status filled with 0x0f), so it matches
 * LIBRESSL_VERSION_NUMBER.
 * LibreSSL only: its SSLeay() is a fixed 0x20000000L and OpenSSL_version_num()
 * behaves differently from release to release, so neither can be trusted.
 * OpenSSL takes the number straight from the API, no text parsing involved.
 * Returns 0 when the text cannot be parsed. */
static unsigned long
ossl_rt_parse_version_num(const char *text)
{
  unsigned int major = 0, minor = 0, patch = 0;
  const char *p;

  if (text == NULL)
    return 0;

  /* Skip an "OpenSSL" / "LibreSSL" style prefix and find the first digit. */
  p = text;
  while (*p && (*p < '0' || *p > '9'))
    p++;
  if (*p == 0)
    return 0;

  if (sscanf(p, "%u.%u.%u", &major, &minor, &patch) < 2)
    return 0;

  /* Use LibreSSL's own 0xMNNFFPPS layout with the status byte filled in as
   * 0x0f, so the result is identical to LIBRESSL_VERSION_NUMBER and existing
   * constant comparisons such as `_opensslv < 0x3050000f` keep working. */
  return ((unsigned long)(major & 0xff) << 28) | ((unsigned long)(minor & 0xff) << 20) |
         ((unsigned long)(patch & 0xff) << 12) | 0x0fUL;
}

unsigned long
ossl_rt_version_num(void)
{
#if defined(LIBRESSL_VERSION_NUMBER)
  /* LibreSSL: SSLeay() is a fixed 0x20000000L and OpenSSL_version_num() is
   * inconsistent across releases, so neither can order versions. The runtime
   * version can only be read from the text; fall back to the build-time
   * constant when that fails. */
  unsigned long v = ossl_rt_parse_version_num(ossl_rt_version_text());
  return v ? v : (unsigned long)LIBRESSL_VERSION_NUMBER;
#elif OPENSSLV_LESS(0x10100000L)
  return (unsigned long)SSLeay();
#else
  return (unsigned long)OpenSSL_version_num();
#endif
}

const char *
ossl_rt_version_text(void)
{
#if defined(LIBRESSL_VERSION_NUMBER) || OPENSSLV_LESS(0x10100000L)
  return SSLeay_version(SSLEAY_VERSION);
#else
  return OpenSSL_version(OPENSSL_VERSION);
#endif
}

int
ossl_rt_is_libressl(void)
{
  const char *text = ossl_rt_version_text();
  return text != NULL && strncmp(text, "LibreSSL", 8) == 0;
}

/* Pack major.minor.patch into the layout of the library that is **actually
 * loaded**.
 *
 * The layout has to follow the real library; looking at major alone is not
 * enough:
 *   OpenSSL 3.0+   0xMNN00PP0  -> patch at bit4
 *   OpenSSL < 3.0  0xMNNFFPPS  -> fix at bit12, the low 4 bits are status
 *   LibreSSL       0xMNNFFPPS  -> legacy layout even when major is already 3
 *                                 (3.8.2 for instance)
 *
 * Only with the runtime layout does a plain unsigned long comparison mean the
 * same as a semantic one. Across majors the high byte dominates, so mixing the
 * two layouts still orders correctly. */
unsigned long long
ossl_pack_version(unsigned int major, unsigned int minor, unsigned int patch)
{
  unsigned long long base =
    ((unsigned long long)(major & 0xff) << 28) | ((unsigned long long)(minor & 0xff) << 20);
  if (major >= 3 && !ossl_rt_is_libressl())
    return base | ((unsigned long long)(patch & 0xff) << 4);
  return base | ((unsigned long long)(patch & 0xff) << 12);
}

int
ossl_rt_version_ge(unsigned long v)
{
  return ossl_rt_version_num() >= v;
}

int
ossl_rt_matches_build(void)
{
  /* Compare major.minor.fix only: OpenSSL's status byte (0xbf and friends)
   * changes when a distro repackages a release, which says nothing about
   * capabilities, so comparing it only produces false alarms. */
  unsigned long rt = ossl_rt_version_num() & 0xfffff000UL;
  unsigned long bt = (unsigned long)OPENSSL_VERSION_NUMBER & 0xfffff000UL;

#if defined(LIBRESSL_VERSION_NUMBER)
  /* For LibreSSL the header constant and the parsed runtime text do not come
   * from the same source, so compare major.minor only and avoid meaningless
   * mismatch warnings. */
  rt &= 0xfff00000UL;
  bt = (unsigned long)LIBRESSL_VERSION_NUMBER & 0xfff00000UL;
#endif
  return rt == bt;
}

/* ---------------------------------------------------------------------------
 * Tongsuo identity and algorithm probes (ROADMAP R-06)
 *
 * See the long comments next to LUAOPENSSL_TONGSUO_INFO_TYPE and
 * ossl_rt_has_cipher() in private.h for why these are probes and not version
 * comparisons.  Everything here is compiled for every OpenSSL / LibreSSL
 * version: the only #if is the capability macro that says whether the
 * OpenSSL_version(int) call exists at all.
 * ------------------------------------------------------------------------- */

const char *
ossl_rt_tongsuo_text(void)
{
#ifdef LUAOPENSSL_HAVE_OPENSSL_VERSION_INFO
  /* Upstream and LibreSSL answer an unknown info type with "not available",
   * never NULL and never a crash (1.1.1, 3.0, 3.5, 4.0, LibreSSL 4.3), so the
   * prefix is the whole test. */
  const char *text = OpenSSL_version(LUAOPENSSL_TONGSUO_INFO_TYPE);
  if (text != NULL && strncmp(text, "Tongsuo", 7) == 0)
    return text;
#endif
  return NULL;
}

int
ossl_rt_is_tongsuo(void)
{
  return ossl_rt_tongsuo_text() != NULL;
}

int
ossl_rt_has_cipher(const char *name)
{
  return EVP_get_cipherbyname(name) != NULL;
}

int
ossl_rt_has_digest(const char *name)
{
  return EVP_get_digestbyname(name) != NULL;
}

int
ossl_rt_has_object(const char *name)
{
  return OBJ_txt2nid(name) != NID_undef;
}

/* ---------------------------------------------------------------------------
 * FIPS mode
 *
 * Pre-3.0 has a process-wide switch: FIPS_mode() reads it, FIPS_mode_set()
 * writes it and fails when no fips-enabled libcrypto is linked.  OpenSSL 3.0
 * removed both: FIPS is now a property query ("fips=yes") on the default
 * library context, and whether a given operation ends up in the fips provider
 * is decided per operation.  EVP_default_properties_is_fips_enabled() reads
 * that query back, EVP_default_properties_enable_fips() writes it.
 *
 * The two are close enough to present one API to openssl.c.  LibreSSL ships
 * neither (it dropped FIPS support), so it reports "always off" and answers
 * the setter with -1 rather than a failure with an empty error queue.
 * ------------------------------------------------------------------------- */

int
ossl_fips_mode_get(void)
{
#if defined(LUAOPENSSL_HAVE_EVP_FIPS_PROPERTY)
  return EVP_default_properties_is_fips_enabled(NULL) ? 1 : 0;
#elif defined(LIBRESSL_VERSION_NUMBER)
  return 0;
#else
  return FIPS_mode() ? 1 : 0;
#endif
}

int
ossl_fips_mode_set(int on)
{
#if defined(LUAOPENSSL_HAVE_EVP_FIPS_PROPERTY)
  /* Returns 1 even when no fips provider is installed: it only sets the
   * default property query, and every later operation then fails on its own
   * when nothing can satisfy it.  That is how OpenSSL 3.x intends it. */
  return EVP_default_properties_enable_fips(NULL, on ? 1 : 0) >= 1 ? 1 : 0;
#elif defined(LIBRESSL_VERSION_NUMBER)
  (void)on;
  return -1;
#else
  return FIPS_mode_set(on ? 1 : 0) >= 1 ? 1 : 0;
#endif
}

/* ---------------------------------------------------------------------------
 * Key type name for keymgmt-only keys
 *
 * A key read back from DER/PEM on OpenSSL 3.x is keymgmt data with no legacy
 * EVP_PKEY_ASN1_METHOD, so EVP_PKEY_id() answers -1 and every NID lookup in
 * openssl_pkey_parse() comes back empty.  EVP_PKEY_get0_type_name() knows the
 * keymgmt name, which is the spelling pkey.new() accepts.  Below 3.0 there is
 * no keymgmt and no such key, and LibreSSL never grew the function, so both
 * answer NULL and the caller keeps using its NID tables.
 * ------------------------------------------------------------------------- */

const char *
ossl_pkey_type_name(const EVP_PKEY *pkey)
{
#if defined(LUAOPENSSL_HAVE_EVP_PKEY_TYPE_NAME)
  if (pkey == NULL)
    return NULL;
  return EVP_PKEY_get0_type_name(pkey);
#else
  (void)pkey;
  return NULL;
#endif
}


/* Below are the shims needed by pre-1.1.0 (1.0.2 included) only: in those
 * releases the structs are public and references are bumped by hand with
 * CRYPTO_add. Since 1.1.0 everything has *_up_ref, so nothing to provide. */
#if OPENSSLV_LESS(0x10100000L)

int
BIO_up_ref(BIO *b)
{
  CRYPTO_add(&b->references, 1, CRYPTO_LOCK_BIO);
  return 1;
}
int
X509_up_ref(X509 *x)
{
  CRYPTO_add(&x->references, 1, CRYPTO_LOCK_X509);
  return 1;
}
int
X509_STORE_up_ref(X509_STORE *s)
{
  CRYPTO_add(&s->references, 1, CRYPTO_LOCK_X509_STORE);
  return 1;
}
int
EVP_PKEY_up_ref(EVP_PKEY *pkey)
{
  CRYPTO_add(&pkey->references, 1, CRYPTO_LOCK_EVP_PKEY);
  return 1;
}

int
SSL_up_ref(SSL *ssl)
{
  CRYPTO_add(&ssl->references, 1, CRYPTO_LOCK_SSL);
  return 1;
}

int
SSL_CTX_up_ref(SSL_CTX *ctx)
{
  CRYPTO_add(&ctx->references, 1, CRYPTO_LOCK_SSL_CTX);
  return 1;
}

int
SSL_SESSION_up_ref(SSL_SESSION *sess)
{
  CRYPTO_add(&sess->references, 1, CRYPTO_LOCK_SSL_SESSION);
  return 1;
}

void
ECDSA_SIG_get0(const ECDSA_SIG *sig, const BIGNUM **pr, const BIGNUM **ps)
{
  *pr = sig->r;
  *ps = sig->s;
}
int
ECDSA_SIG_set0(ECDSA_SIG *sig, BIGNUM *r, BIGNUM *s)
{
  if (r == NULL || s == NULL) return 0;
  BN_free(sig->r);
  BN_free(sig->s);
  sig->r = r;
  sig->s = s;
  return 1;
}

#ifndef OPENSSL_NO_RSA
int
RSA_bits(const RSA *r)
{
  return (BN_num_bits(r->n));
}

void
RSA_get0_key(const RSA *r, const BIGNUM **n, const BIGNUM **e, const BIGNUM **d)
{
  if (n != NULL) *n = r->n;
  if (e != NULL) *e = r->e;
  if (d != NULL) *d = r->d;
}

void
RSA_get0_factors(const RSA *r, const BIGNUM **p, const BIGNUM **q)
{
  if (p != NULL) *p = r->p;
  if (q != NULL) *q = r->q;
}

void
RSA_get0_crt_params(const RSA *r, const BIGNUM **dmp1, const BIGNUM **dmq1, const BIGNUM **iqmp)
{
  if (dmp1 != NULL) *dmp1 = r->dmp1;
  if (dmq1 != NULL) *dmq1 = r->dmq1;
  if (iqmp != NULL) *iqmp = r->iqmp;
}

#if LIBRESSLV_LESS(0x4020000FL) || !defined(LIBRESSL_VERSION_NUMBER)
RSA *
EVP_PKEY_get0_RSA(EVP_PKEY_GET0_CONST(EVP_PKEY) pkey)
{
  if (pkey->type != EVP_PKEY_RSA) {
    return NULL;
  }
  return pkey->pkey.rsa;
}
#endif

int
RSA_set0_key(RSA *r, BIGNUM *n, BIGNUM *e, BIGNUM *d)
{
  /* If the fields n and e in r are NULL, the corresponding input
   * parameters MUST be non-NULL for n and e.  d may be
   * left NULL (in case only the public key is used).
   */
  if ((r->n == NULL && n == NULL) || (r->e == NULL && e == NULL)) return 0;

  if (n != NULL) {
    BN_free(r->n);
    r->n = n;
  }
  if (e != NULL) {
    BN_free(r->e);
    r->e = e;
  }
  if (d != NULL) {
    BN_free(r->d);
    r->d = d;
  }

  return 1;
}

int
RSA_set0_factors(RSA *r, BIGNUM *p, BIGNUM *q)
{
  /* If the fields p and q in r are NULL, the corresponding input
   * parameters MUST be non-NULL.
   */
  if ((r->p == NULL && p == NULL) || (r->q == NULL && q == NULL)) return 0;

  if (p != NULL) {
    BN_free(r->p);
    r->p = p;
  }
  if (q != NULL) {
    BN_free(r->q);
    r->q = q;
  }

  return 1;
}

int
RSA_set0_crt_params(RSA *r, BIGNUM *dmp1, BIGNUM *dmq1, BIGNUM *iqmp)
{
  /* If the fields dmp1, dmq1 and iqmp in r are NULL, the corresponding input
   * parameters MUST be non-NULL.
   */
  if ((r->dmp1 == NULL && dmp1 == NULL) || (r->dmq1 == NULL && dmq1 == NULL)
      || (r->iqmp == NULL && iqmp == NULL))
    return 0;

  if (dmp1 != NULL) {
    BN_free(r->dmp1);
    r->dmp1 = dmp1;
  }
  if (dmq1 != NULL) {
    BN_free(r->dmq1);
    r->dmq1 = dmq1;
  }
  if (iqmp != NULL) {
    BN_free(r->iqmp);
    r->iqmp = iqmp;
  }

  return 1;
}
#endif

#ifndef OPENSSL_NO_HMAC
HMAC_CTX *
HMAC_CTX_new(void)
{
  HMAC_CTX *ctx = OPENSSL_malloc(sizeof(HMAC_CTX));

  if (ctx != NULL) {
    HMAC_CTX_init(ctx);
  }
  return ctx;
}

void
HMAC_CTX_free(HMAC_CTX *ctx)
{
  if (ctx != NULL) {
    HMAC_CTX_cleanup(ctx);
    OPENSSL_free(ctx);
  }
}
#endif

#ifndef OPENSSL_NO_DSA
int
DSA_bits(const DSA *dsa)
{
  return BN_num_bits(dsa->p);
}

#if LIBRESSLV_LESS(0x4020000FL) || !defined(LIBRESSL_VERSION_NUMBER)
DSA *
EVP_PKEY_get0_DSA(EVP_PKEY_GET0_CONST(EVP_PKEY) pkey)
{
  if (pkey->type != EVP_PKEY_DSA) {
    return NULL;
  }
  return pkey->pkey.dsa;
}
#endif

void
DSA_get0_pqg(const DSA *d, const BIGNUM **p, const BIGNUM **q, const BIGNUM **g)
{
  if (p != NULL) *p = d->p;
  if (q != NULL) *q = d->q;
  if (g != NULL) *g = d->g;
}

int
DSA_set0_pqg(DSA *d, BIGNUM *p, BIGNUM *q, BIGNUM *g)
{
  /* If the fields p, q and g in d are NULL, the corresponding input
   * parameters MUST be non-NULL.
   */
  if ((d->p == NULL && p == NULL) || (d->q == NULL && q == NULL) || (d->g == NULL && g == NULL))
    return 0;

  if (p != NULL) {
    BN_free(d->p);
    d->p = p;
  }
  if (q != NULL) {
    BN_free(d->q);
    d->q = q;
  }
  if (g != NULL) {
    BN_free(d->g);
    d->g = g;
  }

  return 1;
}

void
DSA_get0_key(const DSA *d, const BIGNUM **pub_key, const BIGNUM **priv_key)
{
  if (pub_key != NULL) *pub_key = d->pub_key;
  if (priv_key != NULL) *priv_key = d->priv_key;
}

int
DSA_set0_key(DSA *d, BIGNUM *pub_key, BIGNUM *priv_key)
{
  /* If the field pub_key in d is NULL, the corresponding input
   * parameters MUST be non-NULL.  The priv_key field may
   * be left NULL.
   */
  if (d->pub_key == NULL && pub_key == NULL) return 0;

  if (pub_key != NULL) {
    BN_free(d->pub_key);
    d->pub_key = pub_key;
  }
  if (priv_key != NULL) {
    BN_free(d->priv_key);
    d->priv_key = priv_key;
  }

  return 1;
}
#endif

#if LIBRESSLV_LESS(0x4020000FL) || !defined(LIBRESSL_VERSION_NUMBER)
#ifndef OPENSSL_NO_EC
EC_KEY *
EVP_PKEY_get0_EC_KEY(EVP_PKEY_GET0_CONST(EVP_PKEY) pkey)
{
  if (pkey->type != EVP_PKEY_EC) {
    return NULL;
  }
  return pkey->pkey.ec;
}
#endif

#ifndef OPENSSL_NO_DH
DH *
EVP_PKEY_get0_DH(EVP_PKEY_GET0_CONST(EVP_PKEY) pkey)
{
  if (pkey->type != EVP_PKEY_DH) {
    return NULL;
  }
  return pkey->pkey.dh;
}
#endif

int
DH_bits(const DH *dh)
{
  return BN_num_bits(dh->p);
}

void
DH_get0_key(const DH *dh, const BIGNUM **pub_key, const BIGNUM **priv_key)
{
  if (pub_key != NULL) *pub_key = dh->pub_key;
  if (priv_key != NULL) *priv_key = dh->priv_key;
}

int
DH_set0_key(DH *dh, BIGNUM *pub_key, BIGNUM *priv_key)
{
  /* If the field pub_key in dh is NULL, the corresponding input
   * parameters MUST be non-NULL.  The priv_key field may
   * be left NULL.
   */
  if (dh->pub_key == NULL && pub_key == NULL) return 0;

  if (pub_key != NULL) {
    BN_free(dh->pub_key);
    dh->pub_key = pub_key;
  }
  if (priv_key != NULL) {
    BN_free(dh->priv_key);
    dh->priv_key = priv_key;
  }

  return 1;
}
void
DH_get0_pqg(const DH *dh, const BIGNUM **p, const BIGNUM **q, const BIGNUM **g)
{
  if (p != NULL) *p = dh->p;
  if (q != NULL) *q = dh->q;
  if (g != NULL) *g = dh->g;
}

int
DH_set0_pqg(DH *dh, BIGNUM *p, BIGNUM *q, BIGNUM *g)
{
  /* If the fields p and g in d are NULL, the corresponding input
   * parameters MUST be non-NULL.  q may remain NULL.
   */
  if ((dh->p == NULL && p == NULL) || (dh->g == NULL && g == NULL)) return 0;

  if (p != NULL) {
    BN_free(dh->p);
    dh->p = p;
  }
  if (q != NULL) {
    BN_free(dh->q);
    dh->q = q;
  }
  if (g != NULL) {
    BN_free(dh->g);
    dh->g = g;
  }

  if (q != NULL) {
    dh->length = BN_num_bits(q);
  }

  return 1;
}
#endif

int
EVP_CIPHER_CTX_reset(EVP_CIPHER_CTX *ctx)
{
  int ret;

  ret = EVP_CIPHER_CTX_cleanup(ctx);
  if (!ret) EVP_CIPHER_CTX_init(ctx);
  return ret;
}

EVP_MD_CTX *
EVP_MD_CTX_new(void)
{
  EVP_MD_CTX *ctx = OPENSSL_malloc(sizeof(EVP_MD_CTX));
  if (ctx) memset(ctx, 0, sizeof(*ctx));
  return ctx;
}

int
EVP_MD_CTX_reset(EVP_MD_CTX *ctx)
{
  return EVP_MD_CTX_cleanup(ctx);
}

void
EVP_MD_CTX_free(EVP_MD_CTX *ctx)
{
  EVP_MD_CTX_cleanup(ctx);
  OPENSSL_free(ctx);
}

void
X509_REQ_get0_signature(const X509_REQ *req, const ASN1_BIT_STRING **psig, const X509_ALGOR **palg)
{
  if (psig != NULL) *psig = req->signature;
  if (palg != NULL) *palg = req->sig_alg;
}

void
X509_CRL_get0_signature(const X509_CRL *crl, const ASN1_BIT_STRING **psig, const X509_ALGOR **palg)
{
  if (psig != NULL) *psig = crl->signature;
  if (palg != NULL) *palg = crl->sig_alg;
}

const ASN1_TIME *
X509_CRL_get0_lastUpdate(const X509_CRL *crl)
{
  return crl->crl->lastUpdate;
}

const ASN1_TIME *
X509_CRL_get0_nextUpdate(const X509_CRL *crl)
{
  return crl->crl->nextUpdate;
}

#endif /* OPENSSL_VERSION_NUMBER < 0x10100000L &&                                                  \
          !defined(LIBRESSL_VERSION_NUMBER) */

#if OPENSSLV_LESS(0x10100000L) || IS_LIBRESSL()

X509_PUBKEY *
X509_REQ_get_X509_PUBKEY(X509_REQ *req)
{
#if OPENSSLV_LESS(0x10100000L) || LIBRESSLV_LESS(0x3050000fL)
  return req->req_info->pubkey;
#else
  return NULL;
#endif
}

#if !IS_LIBRESSL() || LIBRESSLV_LESS(0x3050000fL)

int
i2d_re_X509_REQ_tbs(X509_REQ *req, unsigned char **pp)
{
  req->req_info->enc.modified = 1;
  return i2d_X509_REQ_INFO(req->req_info, pp);
}

#if !IS_LIBRESSL() || LIBRESSLV_LESS(0x3040100fL)
int
BN_bn2binpad(const BIGNUM *a, unsigned char *to, int tolen)
{
  int ret;
  int sz = BN_num_bytes(a);
  if (sz > tolen) return -1;

  memset(to, 0, tolen);
  ret = BN_bn2bin(a, to + tolen - sz);
  if (ret >= 0) return ret + (tolen - sz);
  return ret;
}
#endif

#if !IS_LIBRESSL() || LIBRESSLV_LESS(0x3030000fL)
const unsigned char *
ASN1_STRING_get0_data(const ASN1_STRING *x)
{
  return x->data;
}

const ASN1_INTEGER *
X509_get0_serialNumber(const X509 *a)
{
  return a->cert_info->serialNumber;
}

const STACK_OF(X509_EXTENSION) * X509_get0_extensions(const X509 *x)
{
  return x->cert_info->extensions;
}

const ASN1_TIME *
X509_REVOKED_get0_revocationDate(const X509_REVOKED *x)
{
  return x->revocationDate;
}

const ASN1_INTEGER *
X509_REVOKED_get0_serialNumber(const X509_REVOKED *x)
{
  return x->serialNumber;
}

const STACK_OF(X509_EXTENSION) * X509_REVOKED_get0_extensions(const X509_REVOKED *r)
{
  return r->extensions;
}

const STACK_OF(X509_EXTENSION) * X509_CRL_get0_extensions(const X509_CRL *crl)
{
  return crl->crl->extensions;
}
#endif /* !IS_LIBRESSL() || LIBRESSLV_LESS(0x3030000fL) */

#ifndef OPENSSL_NO_OCSP

#if !IS_LIBRESSL() || LIBRESSLV_LESS(0x3030000fL)
const OCSP_CERTID *
OCSP_SINGLERESP_get0_id(const OCSP_SINGLERESP *single)
{
  return single->certId;
}
#endif /* !IS_LIBRESSL() || LIBRESSLV_LESS(0x3030000fL) */

const ASN1_GENERALIZEDTIME *
OCSP_resp_get0_produced_at(const OCSP_BASICRESP *bs)
{
  return bs->tbsResponseData->producedAt;
}

const STACK_OF(X509) * OCSP_resp_get0_certs(const OCSP_BASICRESP *bs)
{
  return bs->certs;
}

int
OCSP_resp_get0_id(const OCSP_BASICRESP *bs, const ASN1_OCTET_STRING **pid, const X509_NAME **pname)
{
  const OCSP_RESPID *rid = bs->tbsResponseData->responderId;

  if (rid->type == V_OCSP_RESPID_NAME) {
    *pname = rid->value.byName;
    *pid = NULL;
  } else if (rid->type == V_OCSP_RESPID_KEY) {
    *pid = rid->value.byKey;
    *pname = NULL;
  } else {
    return 0;
  }
  return 1;
}

const ASN1_OCTET_STRING *
OCSP_resp_get0_signature(const OCSP_BASICRESP *bs)
{
  return bs->signature;
}

const X509_ALGOR *
OCSP_resp_get0_tbs_sigalg(const OCSP_BASICRESP *bs)
{
  return bs->signatureAlgorithm;
}
#endif /* OPENSSL_NO_OCSP */

#endif /* !IS_LIBRESSL() || LIBRESSLV_LESS(0x3030000fL) */

#ifndef OPENSSL_NO_TS

#if !IS_LIBRESSL() || LIBRESSLV_LESS(0x3060000fL)

const ASN1_INTEGER *
TS_STATUS_INFO_get0_status(const TS_STATUS_INFO *a)
{
  return a->status;
}
const STACK_OF(ASN1_UTF8STRING) * TS_STATUS_INFO_get0_text(const TS_STATUS_INFO *a)
{
  return a->text;
}

const ASN1_BIT_STRING *
TS_STATUS_INFO_get0_failure_info(const TS_STATUS_INFO *a)
{
  return a->failure_info;
}

int
TS_VERIFY_CTX_add_flags(TS_VERIFY_CTX *ctx, int f)
{
  ctx->flags |= f;
  return ctx->flags;
}

int
TS_VERIFY_CTX_set_flags(TS_VERIFY_CTX *ctx, int f)
{
  ctx->flags = f;
  return ctx->flags;
}

BIO *
TS_VERIFY_CTX_set_data(TS_VERIFY_CTX *ctx, BIO *b)
{
  ctx->data = b;
  return ctx->data;
}

X509_STORE *
TS_VERIFY_CTX_set_store(TS_VERIFY_CTX *ctx, X509_STORE *s)
{
  ctx->store = s;
  return ctx->store;
}

STACK_OF(X509) * TS_VERIFY_CTS_set_certs(TS_VERIFY_CTX *ctx, STACK_OF(X509) * certs)
{
  ctx->certs = certs;
  return ctx->certs;
}

unsigned char *
TS_VERIFY_CTX_set_imprint(TS_VERIFY_CTX *ctx, unsigned char *hexstr, long len)
{
  OPENSSL_free(ctx->imprint);
  ctx->imprint = hexstr;
  ctx->imprint_len = len;
  return ctx->imprint;
}
#endif /* !IS_LIBRESSL() || LIBRESSLV_LESS(0x3060000fL) */
#endif /* OPENSSL_NO_TS */

#endif /* OPENSSLV_LESS(0x10100000L) || IS_LIBRESSL() */

#if IS_LIBRESSL() && LIBRESSLV_LESS(0x3050000fL)
#ifndef OPENSSL_NO_DSA
int
DSA_bits(const DSA *dsa)
{
  return BN_num_bits(dsa->p);
}
#endif

int
i2d_re_X509_tbs(X509 *x, unsigned char **pp)
{
  x->cert_info->enc.modified = 1;
  return i2d_X509_CINF(x->cert_info, pp);
}
#endif /* IS_LIBRESSL() && LIBRESSLV_LESS(0x3050000fL)*/

/* EVP_PKEY_dup fallback for OpenSSL < 3.0 and LibreSSL.
 * Uses BIO-based serialization round-trip to duplicate the key.
 * First tries PKCS#8 PrivateKeyInfo (for private keys),
 * then falls back to SubjectPublicKeyInfo (for public keys). */
#if OPENSSL_VERSION_NUMBER < 0x30000000L || defined(LIBRESSL_VERSION_NUMBER)
EVP_PKEY *
EVP_PKEY_dup(EVP_PKEY *pkey)
{
  EVP_PKEY *dup = NULL;
  BIO *bio = NULL;
  unsigned char *buf = NULL;
  long len;

  if (pkey == NULL)
    return NULL;

  /* Try PKCS#8 PrivateKeyInfo round-trip first (works for private keys) */
  bio = BIO_new(BIO_s_mem());
  if (bio == NULL)
    return NULL;

  if (i2d_PKCS8PrivateKey_bio(bio, pkey, NULL, NULL, 0, NULL, NULL)) {
    len = BIO_get_mem_data(bio, NULL);
    if (len > 0) {
      buf = OPENSSL_malloc((size_t)len);
      if (buf) {
        if (BIO_read(bio, buf, len) == len) {
          const unsigned char *pp = buf;
          dup = d2i_AutoPrivateKey(NULL, &pp, len);
        }
        OPENSSL_free(buf);
        buf = NULL;
      }
    }
  }

  if (dup == NULL) {
    /* Try SubjectPublicKeyInfo round-trip (works for public keys) */
    (void)BIO_reset(bio);
    if (i2d_PUBKEY_bio(bio, pkey)) {
      len = BIO_get_mem_data(bio, NULL);
      if (len > 0) {
        buf = OPENSSL_malloc((size_t)len);
        if (buf) {
          if (BIO_read(bio, buf, len) == len) {
            const unsigned char *pp = buf;
            dup = d2i_PUBKEY(NULL, &pp, len);
          }
          OPENSSL_free(buf);
        }
      }
    }
  }

  BIO_free(bio);
  return dup;
}
#endif

