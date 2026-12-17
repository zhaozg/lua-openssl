/***
cms module for lua-openssl binding

The Cryptographic Message Syntax (CMS) is the IETF's standard for
cryptographically protected messages. It can be used to digitally sign, digest,
authenticate or encrypt any form of digital data. CMS is based on the syntax of
PKCS#7, which in turn is based on the Privacy-Enhanced Mail standard. The
newest version of CMS is specified in RFC 5652.

The architecture of CMS is built around certificate-based key management, such
as the profile defined by the PKIX working group. CMS is used as the key
cryptographic component of many other cryptographic standards, such as S/MIME,
PKCS #12 and the RFC 3161 Digital timestamping protocol.

OpenSSL is open source software that can encrypt, decrypt, sign and verify,
compress and uncompress CMS documents.


CMS are based on apps/cms.c from the OpenSSL dist, so for more information,
you better see the documentation for OpenSSL.
cms api need flags, not support "detached", "nodetached", "text", "nointern",
"noverify", "nochain", "nocerts", "noattr", "binary", "nosigs"

OpenSSL not give full document about CMS api, so some function will be dangers.

@module cms
@usage
  cms = require('openssl').cms
*/
#include "openssl.h"
#include "private.h"
#ifndef OPENSSL_NO_CMS
#include <openssl/cms.h>

static LuaL_Enumeration cms_flags[] = {
  { "text",                  0x1                                          },
  { "nocerts",               0x2                                          },
  { "no_content_verify",     0x04                                         },
  { "no_attr_verify",        0x8                                          },
  { "nosigs",                (CMS_NO_CONTENT_VERIFY | CMS_NO_ATTR_VERIFY) },
  { "nointern",              0x10                                         },
  { "no_signer_cert_verify", 0x20                                         },
  { "noverify",              0x20                                         },
  { "detached",              0x40                                         },
  { "binary",                0x80                                         },
  { "noattr",                0x100                                        },
  { "nosmimecap",            0x200                                        },
  { "nooldmimetype",         0x400                                        },
  { "crlfeol",               0x800                                        },
  { "stream",                0x1000                                       },
  { "nocrl",                 0x2000                                       },
  { "partial",               0x4000                                       },
  { "reuse_digest",          0x8000                                       },
  { "use_keyid",             0x10000                                      },
  { "debug_decrypt",         0x20000                                      },
  { "key_param",             0x40000                                      },
  { NULL,                    -1                                           }
};

/***
read cms object from input bio or string

@function read
@tparam bio|string input
@tparam[opt='auto'] string format, support 'auto','smime','der','pem'
  auto will only try 'der' or 'pem'
@tparam[opt=nil] openssl.bio content, only used when format is 'smime'
@treturn cms
*/
static int
openssl_cms_read(lua_State *L)
{
  BIO *in = load_bio_object(L, 1);
  int  fmt = luaL_checkoption(L, 2, "auto", format);
  BIO *data = NULL;
  int  ret = 0;

  CMS_ContentInfo *cms = NULL;
  if (fmt == FORMAT_AUTO) {
    fmt = bio_is_der(in) ? FORMAT_DER : FORMAT_PEM;
  }
  if (fmt == FORMAT_DER) {
    cms = d2i_CMS_bio(in, NULL);
  } else if (fmt == FORMAT_PEM) {
    cms = PEM_read_bio_CMS(in, NULL, NULL, NULL);
  } else if (fmt == FORMAT_SMIME) {
    cms = SMIME_read_CMS(in, &data);
  }

  BIO_free(in);

  if (cms) {
    PUSH_OBJECT(cms, "openssl.cms");
    ret = 1;
    if (data != NULL) {
      PUSH_OBJECT(data, "openssl.bio");
      ret = 2;
    }
  }
  return ret;
}

/***
write cms object to bio object

@function export
@tparam cms cms
@tparam[opt] openssl.bio data
@tparam[opt=0] number flags
@tparam[opt='smime'] string format
@treturn string
@treturn[2] nil on failure
@treturn[2] string error message
*/
static int
openssl_cms_export(lua_State *L)
{
  CMS_ContentInfo *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  BIO             *in = lua_isnoneornil(L, 2) ? NULL : load_bio_object(L, 2);
  int              flags = luaL_optint(L, 3, 0);
  int              fmt = luaL_checkoption(L, 4, "smime", format);
  int              ret = 0;
  BIO             *out = BIO_new(BIO_s_mem());

  if (fmt == FORMAT_SMIME)
    ret = SMIME_write_CMS(out, cms, in, flags);
  else if (fmt == FORMAT_PEM)
    ret = PEM_write_bio_CMS_stream(out, cms, in, flags);
  else if (fmt == FORMAT_DER)
    ret = i2d_CMS_bio_stream(out, cms, in, flags);

  if (ret == 1) {
    BUF_MEM *mem;
    BIO_get_mem_ptr(out, &mem);
    lua_pushlstring(L, mem->data, mem->length);
  }

  if (in != NULL) BIO_free(in);
  if (out != NULL) BIO_free(out);

  return (ret == 1) ? 1 : openssl_pushresult(L, ret);
}

/***
create empty cms object
@function new
@treturn cms
*/

static int
openssl_cms_new(lua_State *L)
{
  CMS_ContentInfo *cms = CMS_ContentInfo_new();
  int              ret = 0;
  if (cms) {
    PUSH_OBJECT(cms, "openssl.cms");
    ret = 1;
  }
  return ret;
}

/***
create cms object from string or bio object
@function data
@tparam openssl.bio input
@tparam[opt=0] number flags
@treturn cms
*/
static int
openssl_cms_data_create(lua_State *L)
{
  BIO             *in = load_bio_object(L, 1);
  int              flags = luaL_optint(L, 2, 0);
  int              ret = 0;
  CMS_ContentInfo *cms = CMS_data_create(in, flags);
  BIO_free(in);
  if (cms) {
    PUSH_OBJECT(cms, "openssl.cms");
    ret = 1;
  }
  return ret;
}

static int openssl_compress_nid[] = { NID_zlib_compression,
#ifdef NID_rle_compression
                                      NID_rle_compression,
#endif
                                      NID_undef };

/***
create compress cms object
@function compress
@tparam openssl.bio input
@tparam string alg, zlib or rle
@tparam[opt=0] number flags
@treturn cms
*/
static int
openssl_cms_compress(lua_State *L)
{
  BIO         *in = load_bio_object(L, 1);
  int          ret = 0, nid = NID_undef;
  unsigned int flags = 0;
  const char  *compress_options[] = { "zlib",
#ifdef NID_rle_compression
                                     "rle",
#endif
                                     NULL };
  CMS_ContentInfo *cms;

  nid = luaL_checkoption(L, 2, "zlib", compress_options);
  flags = luaL_optint(L, 3, 0);
  nid = openssl_compress_nid[nid];

  cms = CMS_compress(in, nid, flags);
  BIO_free(in);

  if (cms) {
    PUSH_OBJECT(cms, "openssl.cms");
    ret = 1;
  } else
    ret = openssl_pushresult(L, 0);

  return ret;
}

/***
uncompress cms object
@function uncompress
@tparam cms cms
@tparam[opt=nil] openssl.bio dcont default nil for normal, in the rare case where the compressed content is
detached.
@tparam[opt=0] number flags
@treturn string
*/
static int
openssl_cms_uncompress(lua_State *L)
{
  CMS_ContentInfo *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  BIO             *in = lua_isnoneornil(L, 2) ? NULL : load_bio_object(L, 2);
  int              flags = luaL_optint(L, 3, 0);
  BIO             *out = BIO_new(BIO_s_mem());

  int ret = CMS_uncompress(cms, in, out, flags);
  if (ret == 1) {
    BUF_MEM *mem;
    BIO_get_mem_ptr(out, &mem);
    lua_pushlstring(L, mem->data, mem->length);
  }
  BIO_free(in);
  BIO_free(out);
  return ret == 1 ? 1 : openssl_pushresult(L, ret);
}

/***
sign data with cert and key

@function sign
@tparam[opt] openssl.x509 signcert signer certificate, omit to create a
  partial CMS for adding signers later via add_signers
@tparam[opt] openssl.evp_pkey pkey signer private key, omit to create a
  partial CMS
@tparam[opt] bio|string input data to sign, omit when flags contains
  cms.flags.partial
@tparam[opt] table certs additional certificates to include
@tparam[opt=0] number flags signing flags, see cms.flags
@treturn cms signed cms object
@treturn[2] nil on failure
@treturn[2] string error message
@treturn[2] number error code
@usage
-- one-shot signing
local c = cms.sign(cert, pkey, "hello world")

-- step-by-step signing with add_signers (partial)
local c = cms.sign(nil, nil, nil, {}, cms.flags.stream + cms.flags.partial)
c:add_signers(cert, pkey)
c:final("hello world")
*/
static int
openssl_cms_sign(lua_State *L)
{
  /* look aat apps/cms.c operation & SMIME_SIGNERS */
  X509     *signcert = lua_isnoneornil(L, 1) ? NULL : CHECK_OBJECT(1, X509, "openssl.x509");
  EVP_PKEY *pkey = lua_isnoneornil(L, 2) ? NULL : CHECK_OBJECT(2, EVP_PKEY, "openssl.evp_pkey");
  BIO      *data = lua_isnoneornil(L, 3) ? NULL : load_bio_object(L, 3);
  STACK_OF(X509) *certs = openssl_sk_x509_fromtable(L, 4);
  unsigned int flags = luaL_optint(L, 5, 0);
  int          ret = 0;

  CMS_ContentInfo *cms = CMS_sign(signcert, pkey, certs, data, flags);
  if (data) BIO_free(data);

  sk_X509_pop_free(certs, X509_free);
  if (cms) {
    PUSH_OBJECT(cms, "openssl.cms");
    ret = 1;
  }
  return ret;
}

/***
verify signed cms object
@function verify
@tparam cms signed
@tparam stack_of_x509 signers
@tparam[opt] x509_store store trust certificates store
@tparam[opt] openssl.bio message
@tparam[opt=0] number flags
@treturn string content
@treturn[2] nil on failure
@treturn[2] string error message
*/
static int
openssl_cms_verify(lua_State *L)
{
  CMS_ContentInfo *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  STACK_OF(X509) *signers = openssl_sk_x509_fromtable(L, 2);
  X509_STORE  *trust = CHECK_OBJECT(3, X509_STORE, "openssl.x509_store");
  BIO         *in = lua_isnoneornil(L, 4) ? NULL : load_bio_object(L, 4);
  unsigned int flags = luaL_optint(L, 5, 0);
  BIO         *out = BIO_new(BIO_s_mem());
  int          ret = CMS_verify(cms, signers, trust, in, out, flags);
  if (ret == 1) {
    BUF_MEM *mem;
    BIO_get_mem_ptr(out, &mem);
    lua_pushlstring(L, mem->data, mem->length);
  }
  sk_X509_pop_free(signers, X509_free);

  if (in != NULL) BIO_free(in);
  if (out != NULL) BIO_free(out);

  return ret == 1 ? 1 : openssl_pushresult(L, ret);
}

/***
create encryptdata cms
@function EncryptedData_encrypt
@tparam bio|string input
@tparam string key
@tparam[opt='des-ede3-cbc'] string|evp_cipher cipher_alg
@tparam[opt=0] number flags
@treturn cms object
@treturn[2] nil on failure
@treturn[2] string error message
*/
static int
openssl_cms_EncryptedData_encrypt(lua_State *L)
{
  BIO              *in = load_bio_object(L, 1);
  size_t            klen;
  const char       *key = luaL_checklstring(L, 2, &klen);
  const EVP_CIPHER *ciphers = get_cipher(L, 3, "aes-128-cbc");
  unsigned int      flags = luaL_optint(L, 4, 0);
  int               ret = 0;

  CMS_ContentInfo *cms
    = CMS_EncryptedData_encrypt(in, ciphers, (const unsigned char *)key, klen, flags);
  BIO_free(in);
  if (cms) {
    PUSH_OBJECT(cms, "openssl.cms");
    ret = 1;
  }
  return ret;
}

/***
decrypt encryptdata cms
@function EncryptedData_decrypt
@tparam cms encrypted
@tparam string key
@tparam[opt] openssl.bio dcont
@tparam[opt=0] number flags
@treturn boolean result
*/
static int
openssl_cms_EncryptedData_decrypt(lua_State *L)
{
  CMS_ContentInfo *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  size_t           klen;
  const char      *key = luaL_checklstring(L, 2, &klen);
  BIO             *dcont = lua_isnoneornil(L, 3) ? NULL : load_bio_object(L, 3);
  unsigned int     flags = luaL_optint(L, 4, 0);
  BIO             *out = BIO_new(BIO_s_mem());

  int ret = CMS_EncryptedData_decrypt(cms, (const unsigned char *)key, klen, dcont, out, flags);
  if (ret == 1) {
    BUF_MEM *mem;
    BIO_get_mem_ptr(out, &mem);
    lua_pushlstring(L, mem->data, mem->length);
  }
  BIO_free(dcont);
  BIO_free(out);
  return ret == 1 ? 1 : openssl_pushresult(L, ret);
}

/***
create digest cms
@function digest_create
@tparam bio|string input
@tparam[opt='sha256'] string|evp_md digest_alg
@tparam[opt=0] number flags
@treturn cms object
@treturn[2] nil on failure
@treturn[2] string error message
*/
static int
openssl_cms_digest_create(lua_State *L)
{
  BIO          *in = load_bio_object(L, 1);
  const EVP_MD *md = get_digest(L, 2, "sha256");
  unsigned int  flags = luaL_optint(L, 3, 0);
  int           ret = 0;

  CMS_ContentInfo *cms = CMS_digest_create(in, md, flags);
  BIO_free(in);
  if (cms) {
    PUSH_OBJECT(cms, "openssl.cms");
    ret = 1;
  }
  return ret;
}

/***
verify digest cms
@function digest_verify
@tparam cms digested
@tparam[opt] string|bio dcont
@tparam[opt=0] number flags
@treturn boolean result
*/
static int
openssl_cms_digest_verify(lua_State *L)
{
  CMS_ContentInfo *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  BIO             *dcont = lua_isnoneornil(L, 2) ? NULL : load_bio_object(L, 2);
  unsigned int     flags = luaL_optint(L, 3, 0);
  BIO             *out = BIO_new(BIO_s_mem());

  int ret = CMS_digest_verify(cms, dcont, out, flags);
  if (ret == 1) {
    BUF_MEM *mem;
    BIO_get_mem_ptr(out, &mem);
    lua_pushlstring(L, mem->data, mem->length);
  }
  BIO_free(dcont);
  BIO_free(out);

  return ret == 1 ? 1 : openssl_pushresult(L, ret);
}

static char *
memdup(const char *src, size_t len)
{
  int   add = 0;
  char *buffer;

  if (src && len > 0) {
    add = 1;
  } else
    /* no len and a NULL src pointer! */
    return strdup("");

  buffer = malloc(len + add);
  if (!buffer) return NULL; /* fail */

  memcpy(buffer, src, len);

  /* if len unknown do null termination */
  if (add) buffer[len] = '\0';

  return buffer;
}

/***
encrypt with receipt certs
@function encrypt
@tparam stack_of_x509 receipt certs
@tparam bio|string input
@tparam[opt='des-ede3-cbc'] string|evp_cipher cipher_alg
@tparam[opt=0] number flags
@tparam[opt=nil] table options, support key, keyid, password fields,
  and values must be string type
@treturn cms
*/
static int
openssl_cms_encrypt(lua_State *L)
{
  BIO *in = load_bio_object(L, 1);
  STACK_OF(X509) *encerts = openssl_sk_x509_fromtable(L, 2);
  const EVP_CIPHER *ciphers = get_cipher(L, 3, "aes-128-cbc");
  unsigned int      flags = luaL_optint(L, 4, CMS_PARTIAL);

  CMS_ContentInfo *cms = CMS_encrypt(encerts, in, ciphers, flags);
  int              ret = 1;
  if (cms) {
    if (lua_istable(L, 2)) {
      CMS_RecipientInfo *recipient;

      lua_getfield(L, 2, "key");
      lua_getfield(L, 2, "keyid");

      luaL_argcheck(
        L, lua_isstring(L, -1) && lua_isstring(L, -2), 2, "key and keyid field must be string");

      {
        size_t keylen, keyidlen;

        const char *key = luaL_checklstring(L, -2, &keylen);
        const char *keyid = luaL_checklstring(L, -1, &keyidlen);

        key = memdup(key, keylen);
        keyid = memdup(keyid, keyidlen);

        recipient = CMS_add0_recipient_key(cms,
                                           NID_undef,
                                           (unsigned char *)key,
                                           keylen,
                                           (unsigned char *)keyid,
                                           keyidlen,
                                           NULL,
                                           NULL,
                                           NULL);
        if (!recipient) ret = 0;
      }
      lua_pop(L, 2);

      if (ret) {
        lua_getfield(L, 2, "password");
        luaL_argcheck(L, lua_isstring(L, -1), 2, "password field must be string");
        {
          const char *passwd = lua_tostring(L, -1);
          passwd = OPENSSL_strdup(passwd);
          recipient = CMS_add0_recipient_password(
            cms, -1, NID_undef, NID_undef, (unsigned char *)passwd, -1, NULL);
          if (!recipient) ret = 0;
          passwd = NULL;
        }
        lua_pop(L, 1);
      }
    }

    if (ret) {
      if (flags & (CMS_STREAM | CMS_PARTIAL)) ret = CMS_final(cms, in, NULL, flags);
    }
  }
  BIO_free(in);
  sk_X509_pop_free(encerts, X509_free);
  if (ret == 1)
    PUSH_OBJECT(cms, "openssl.cms");
  else
    ret = openssl_pushresult(L, ret);
  return ret;
}

/***
decrypt cms message
@function decrypt
@tparam cms message
@tparam openssl.evp_pkey pkey
@tparam openssl.x509 receipt
@tparam[opt] openssl.bio dcont output object
@tparam[opt=0] number flags
@tparam[opt=nil] table options may have key, keyid, password field,
  and values must be string type
@treturn string decrypted message
@treturn[2] nil on failure
@treturn[2] string error message
*/
static int
openssl_cms_decrypt(lua_State *L)
{
  CMS_ContentInfo *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  EVP_PKEY        *pkey = CHECK_OBJECT(2, EVP_PKEY, "openssl.evp_pkey");
  X509            *x509 = CHECK_OBJECT(3, X509, "openssl.x509");
  BIO             *dcont = lua_isnoneornil(L, 4) ? NULL : load_bio_object(L, 4);
  unsigned int     flags = luaL_optint(L, 5, 0);
  int              ret = 1;
  BIO             *out = BIO_new(BIO_s_mem());

  if (lua_istable(L, 6)) {
    lua_getfield(L, 6, "password");
    luaL_argcheck(L, lua_isstring(L, -1), 6, "password field must be string");

    {
      unsigned char *passwd = (unsigned char *)lua_tostring(L, -1);
      ret = CMS_decrypt_set1_password(cms, passwd, -1);
    }
    lua_pop(L, 1);

    if (ret) {
      lua_getfield(L, 6, "key");
      lua_getfield(L, 6, "keyid");

      luaL_argcheck(
        L, lua_isstring(L, -1) && lua_isstring(L, -2), 6, "key and keyid field must be string");

      {
        size_t         keylen, keyidlen;
        unsigned char *key = (unsigned char *)lua_tolstring(L, -2, &keylen);
        unsigned char *keyid = (unsigned char *)lua_tolstring(L, -1, &keyidlen);
        ret = CMS_decrypt_set1_key(cms, key, keylen, keyid, keyidlen);
      }
      lua_pop(L, 2);
    }
  }

  if (ret == 1) {
    ret = CMS_decrypt_set1_pkey(cms, pkey, x509);
    if (ret == 1) {
      ret = CMS_decrypt(cms, NULL, NULL, dcont, out, flags);

      if (ret == 1) {
        BUF_MEM *mem;
        BIO_get_mem_ptr(out, &mem);
        lua_pushlstring(L, mem->data, mem->length);
      }
    }
  }

  if (dcont) BIO_free(dcont);
  BIO_free(out);

  return ret == 1 ? 1 : openssl_pushresult(L, ret);
}

static const luaL_Reg R[] = {
  { "read",                  openssl_cms_read                  },
  { "export",                openssl_cms_export                },

  { "new",                   openssl_cms_new                   },
  { "data",                  openssl_cms_data_create           },
  { "compress",              openssl_cms_compress              },
  { "uncompress",            openssl_cms_uncompress            },

  { "sign",                  openssl_cms_sign                  },
  { "verify",                openssl_cms_verify                },
  { "encrypt",               openssl_cms_encrypt               },
  { "decrypt",               openssl_cms_decrypt               },

  { "digest_create",         openssl_cms_digest_create         },
  { "digest_verify",         openssl_cms_digest_verify         },

  { "EncryptedData_encrypt", openssl_cms_EncryptedData_encrypt },
  { "EncryptedData_decrypt", openssl_cms_EncryptedData_decrypt },

  { NULL,                    NULL                              }
};

/* CMS object */
/***
openssl.cms object
@type cms
@warning some api undocumented, dangers!!!
*/

/***
get type of cms object
@function type
@treturn asn1_object type of cms
*/
static int
openssl_cms_type(lua_State *L)
{
  CMS_ContentInfo   *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  const ASN1_OBJECT *obj = CMS_get0_type(cms);
  PUSH_OBJECT(obj, "openssl.asn1_object");

  return 1;
}

/* CMS_ContentInfo_new() creates an "empty" CMS whose contentType is not
 * set. Several OpenSSL accessors (CMS_get0_content, CMS_is_detached,
 * CMS_set_detached, CMS_final) do not handle that case and crash, so guard
 * them: only run them on a CMS that already has a content type. */
static int
cms_has_content_type(CMS_ContentInfo *cms)
{
  const ASN1_OBJECT *type = CMS_get0_type(cms);
  return type != NULL && OBJ_obj2nid(type) != NID_undef;
}

/***
get detached state

@function detached
@treturn boolean true for detached, false otherwise
@tparam[opt] boolean detach set detached state
@treturn[2] nil on failure
@treturn[2] string error message
@treturn[2] number error code
@usage
local c = cms.sign(cert, pkey, "hello world")
if c:detached() then print("detached") end
*/
static int
openssl_cms_detached(lua_State *L)
{
  CMS_ContentInfo *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  int              ret = 0;
  if (lua_isnone(L, 2)) {
    if (!cms_has_content_type(cms)) {
      /* empty CMS is not detached */
      lua_pushboolean(L, 0);
      return 1;
    }
    ret = CMS_is_detached(cms);
    lua_pushboolean(L, ret);
    return 1;
  } else {
    int detached = auxiliar_checkboolean(L, 2);
    if (!cms_has_content_type(cms)) {
      return openssl_pushresult(L, 0);
    }
    ret = CMS_set_detached(cms, detached);
  }
  return openssl_pushresult(L, ret);
}

/***
get content of cms object

@function content
@treturn string content, nil if the CMS has no content (e.g. an empty
  cms.new() object or a detached signature)
@usage
local data = c:content()
if data then print(data) end
*/
static int
openssl_cms_content(lua_State *L)
{
  CMS_ContentInfo    *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  ASN1_OCTET_STRING **content;
  int                 ret = 0;
  if (!cms_has_content_type(cms)) {
    /* empty CMS has no content */
    return 0;
  }
  content = CMS_get0_content(cms);
  if (content && *content) {
    ASN1_OCTET_STRING *s = *content;
    lua_pushlstring(L, (const char *)ASN1_STRING_get0_data(s), ASN1_STRING_length(s));
    ret = 1;
  }
  return ret;
}
/***
add signers to CMS structure

@function add_signers
@tparam cms cms object to add signers to, typically created by
  cms.sign(nil, nil, nil, certs, cms.flags.stream + cms.flags.partial)
@tparam openssl.x509 signer signer certificate for signing
@tparam openssl.evp_pkey pkey private key for signing
@tparam[opt='sha256'] string digest digest algorithm name
@tparam[opt=0] number flags CMS signing flags, see cms.flags
@treturn cms the cms object itself, for chaining
@treturn[2] nil on failure
@treturn[2] string error message
@treturn[2] number error code
@usage
local c = cms.sign(nil, nil, nil, {}, cms.flags.stream + cms.flags.partial)
c:add_signers(cert, pkey)
c:final("hello world")
*/
static int
openssl_cms_add_signers(lua_State *L)
{
  CMS_ContentInfo *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  X509            *signer = CHECK_OBJECT(2, X509, "openssl.x509");
  EVP_PKEY        *pkey = CHECK_OBJECT(3, EVP_PKEY, "openssl.evp_pkey");
  /* pkey picks the digest when md is omitted: SM3 for SM2, none for EdDSA /
   * PQC signature algorithms */
  const EVP_MD    *sign_md = get_digest_for_pkey(L, 4, "sha256", pkey);
  unsigned int     flags = luaL_optint(L, 5, 0);

  ERR_clear_error();
  CMS_SignerInfo *si = CMS_add1_signer(cms, signer, pkey, sign_md, flags);
  if (si == NULL) {
    return openssl_pushresult(L, 0);
  }
  lua_pushvalue(L, 1);
  return 1;
}

/***
get signers from CMS structure
@function get_signers
@tparam cms cms object to get signers from
@treturn table array of x509 certificates
*/
static int
openssl_cms_get_signers(lua_State *L)
{
  CMS_ContentInfo *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  STACK_OF(X509) *signers = CMS_get0_signers(cms);
  int ret = 0;
  if (signers) {
    openssl_sk_x509_totable(L, signers);
    sk_X509_free(signers);
    ret = 1;
  }
  return ret;
}

/***
extract the data content from CMS object
@function data
@tparam[opt=0] number flags optional flags for data extraction
@treturn string extracted data content
*/
static int
openssl_cms_data(lua_State *L)
{
  CMS_ContentInfo *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  unsigned int     flags = luaL_optint(L, 2, 0);
  BIO             *out = BIO_new(BIO_s_mem());

  int ret = CMS_data(cms, out, flags);
  if (ret == 1) {
    BUF_MEM *mem;
    BIO_get_mem_ptr(out, &mem);
    lua_pushlstring(L, mem->data, mem->length);
  } else
    ret = openssl_pushresult(L, ret);
  BIO_free(out);
  return ret;
}

/***
finalize CMS object processing with provided input

@function final
@tparam string|bio input data to finalize the CMS with
@tparam[opt=CMS_STREAM] number flags optional flags for finalization
@treturn boolean true on success
@treturn[2] nil on failure
@treturn[2] string error message
@treturn[2] number error code
@usage
local c = cms.sign(nil, nil, nil, {}, cms.flags.stream + cms.flags.partial)
c:add_signers(cert, pkey)
c:final("hello world")
*/
static int
openssl_cms_final(lua_State *L)
{
  CMS_ContentInfo *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  BIO             *in = load_bio_object(L, 2);
  int              flags = luaL_optint(L, 3, CMS_STREAM);
  int              ret;

  if (!cms_has_content_type(cms)) {
    /* final() needs a CMS with a content type, e.g. created by
     * cms.sign(nil,nil,nil,{},cms.flags.partial); a bare cms.new()
     * object cannot be finalized */
    BIO_free(in);
    return openssl_pushresult(L, 0);
  }
  ret = CMS_final(cms, in, NULL, flags);
  BIO_free(in);
  return openssl_pushresult(L, ret);
}

/* OPENSSL_free is a function-like macro and cannot be used directly as a
 * callback, so wrap it for sk_OPENSSL_STRING_pop_free(). */
static void
openssl_string_free(char *s)
{
  OPENSSL_free(s);
}

static STACK_OF(GENERAL_NAMES) * make_names_stack(STACK_OF(OPENSSL_STRING) * ns)
{
  int i;
  STACK_OF(GENERAL_NAMES) * ret;
  GENERAL_NAMES *gens = NULL;
  GENERAL_NAME  *gen = NULL;
  ret = sk_GENERAL_NAMES_new_null();
  if (!ret) goto err;
  for (i = 0; i < sk_OPENSSL_STRING_num(ns); i++) {
    char *str = sk_OPENSSL_STRING_value(ns, i);
    gen = a2i_GENERAL_NAME(NULL, NULL, NULL, GEN_EMAIL, str, 0);
    if (!gen) goto err;
    gens = GENERAL_NAMES_new();
    if (!gens) goto err;
    if (!sk_GENERAL_NAME_push(gens, gen)) goto err;
    gen = NULL;
    if (!sk_GENERAL_NAMES_push(ret, gens)) goto err;
    gens = NULL;
  }

  return ret;

err:
  if (ret) sk_GENERAL_NAMES_pop_free(ret, GENERAL_NAMES_free);
  if (gens) GENERAL_NAMES_free(gens);
  if (gen) GENERAL_NAME_free(gen);
  return NULL;
}

static CMS_ReceiptRequest *
make_receipt_request(STACK_OF(OPENSSL_STRING) * rr_to,
                     int rr_allorfirst,
                     STACK_OF(OPENSSL_STRING) * rr_from)
{
  /* note: on success rct_to/rct_from are owned by the returned
   * CMS_ReceiptRequest and freed by CMS_ReceiptRequest_free() */
  STACK_OF(GENERAL_NAMES) * rct_to = NULL, *rct_from = NULL;
  CMS_ReceiptRequest *rr;
  rct_to = make_names_stack(rr_to);
  if (!rct_to) goto err;
  if (rr_from) {
    rct_from = make_names_stack(rr_from);
    if (!rct_from) goto err;
  }
  rr = CMS_ReceiptRequest_create0(NULL, -1, rr_allorfirst, rct_from, rct_to);
  return rr;
err:
  if (rct_to) sk_GENERAL_NAMES_pop_free(rct_to, GENERAL_NAMES_free);
  if (rct_from) sk_GENERAL_NAMES_pop_free(rct_from, GENERAL_NAMES_free);
  return NULL;
}

/***
add receipt request to CMS structure

@function add_receipt
@tparam cms cms object to add receipt to, must contain at least one signer
@tparam table receipt_to array of recipient emails
@tparam table receipt_from array of sender emails
@tparam[opt] boolean all_or_first request receipt from all or first recipient
@treturn cms the cms object itself, for chaining
@treturn[2] nil on failure
@treturn[2] string error message
@treturn[2] number error code
@usage
local c = cms.sign(cert, pkey, "hello world")
c:add_receipt({ "alice@example.com" }, { "bob@example.com" })
*/
static int
openssl_cms_add_receipt(lua_State *L)
{
  CMS_ContentInfo *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  STACK_OF(CMS_SignerInfo) *sis = CMS_get0_SignerInfos(cms);
  STACK_OF(OPENSSL_STRING) *rr_to = NULL, *rr_from = NULL;
  int                 i, ret, rr_allorfirst = 0;
  CMS_SignerInfo     *si;
  CMS_ReceiptRequest *receipt;

  luaL_argcheck(
    L, sis != NULL && sk_CMS_SignerInfo_num(sis) > 0, 1, "must have at least one signer info");
  luaL_checktype(L, 2, LUA_TTABLE);
  luaL_argcheck(L, lua_rawlen(L, 2) > 0, 2, "must have at least one recipient");
  luaL_checktype(L, 3, LUA_TTABLE);
  luaL_argcheck(L, lua_rawlen(L, 3) > 0, 3, "must have at least one signer");
  rr_allorfirst = lua_toboolean(L, 4);

  rr_to = sk_OPENSSL_STRING_new_null();
  rr_from = sk_OPENSSL_STRING_new_null();

  /* duplicate strings: lua_tostring pointers are only valid while the
   * strings are referenced on the Lua stack, but they are consumed later
   * inside make_receipt_request() */
  for (i = 1; i <= lua_rawlen(L, 2); i++) {
    const char *s = NULL;
    lua_rawgeti(L, 2, i);
    s = lua_tostring(L, -1);
    lua_pop(L, 1);
    if (s) sk_OPENSSL_STRING_push(rr_to, OPENSSL_strdup(s));
  }

  for (i = 1; i <= lua_rawlen(L, 3); i++) {
    const char *s = NULL;
    lua_rawgeti(L, 3, i);
    s = lua_tostring(L, -1);
    lua_pop(L, 1);
    if (s) sk_OPENSSL_STRING_push(rr_from, OPENSSL_strdup(s));
  }
  si = sk_CMS_SignerInfo_value(sis, 0);

  receipt = make_receipt_request(rr_to, rr_allorfirst, rr_from);

  if (rr_to) sk_OPENSSL_STRING_pop_free(rr_to, openssl_string_free);
  if (rr_from) sk_OPENSSL_STRING_pop_free(rr_from, openssl_string_free);

  if (!receipt) luaL_error(L, "error in make_receipt_request");

  ret = CMS_add1_ReceiptRequest(si, receipt);
  if (ret == 1) {
    CMS_ReceiptRequest_free(receipt);
    lua_pushvalue(L, 1);
    return 1;
  }
  CMS_ReceiptRequest_free(receipt);
  return openssl_pushresult(L, ret);
}

/***
sign receipt for CMS message
@function sign_receipt
@tparam openssl.x509 signcert certificate to use for signing receipt
@tparam openssl.evp_pkey pkey private key for signing
@tparam[opt] table other additional certificates
@tparam[opt] number flags signing flags
@treturn cms signed receipt CMS object or nil if failed
*/
static int
openssl_cms_sign_receipt(lua_State *L)
{
  CMS_ContentInfo *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  X509            *signcert = CHECK_OBJECT(2, X509, "openssl.x509");
  EVP_PKEY        *pkey = CHECK_OBJECT(3, EVP_PKEY, "openssl.evp_pkey");
  STACK_OF(X509) *other = openssl_sk_x509_fromtable(L, 4);
  unsigned int flags = luaL_optint(L, 5, 0);

  STACK_OF(CMS_SignerInfo) *sis = CMS_get0_SignerInfos(cms);
  if (sis) {
    CMS_SignerInfo  *si = sk_CMS_SignerInfo_value(sis, 0);
    CMS_ContentInfo *srcms = CMS_sign_receipt(si, signcert, pkey, other, flags);
    if (srcms) {
      PUSH_OBJECT(srcms, "openssl.cms");
      sk_X509_pop_free(other, X509_free);
      return 1;
    }
  }
  sk_X509_pop_free(other, X509_free);
  return openssl_pushresult(L, 0);
}

/***
verify receipt for CMS message
@function verify_receipt
@tparam cms rcms receipt CMS object to verify
@tparam cms cms original CMS object
@tparam[opt] table other additional certificates
@tparam x509_store store certificate store for verification
@tparam[opt] number flags verification flags
@treturn boolean result true if receipt is valid
*/
static int
openssl_cms_verify_receipt(lua_State *L)
{
  CMS_ContentInfo *rcms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  CMS_ContentInfo *cms = CHECK_OBJECT(2, CMS_ContentInfo, "openssl.cms");
  STACK_OF(X509) *other = openssl_sk_x509_fromtable(L, 3);
  X509_STORE  *store = CHECK_OBJECT(4, X509_STORE, "openssl.x509_store");
  unsigned int flags = luaL_optint(L, 5, 0);

  int ret = CMS_verify_receipt(rcms, cms, other, store, flags);
  lua_pushboolean(L, ret > 0);
  sk_X509_pop_free(other, X509_free);
  return 1;
}

static int
openssl_cms_free(lua_State *L)
{
  CMS_ContentInfo *cms = CHECK_OBJECT(1, CMS_ContentInfo, "openssl.cms");
  CMS_ContentInfo_free(cms);

  return 0;
}

static luaL_Reg cms_ctx_funs[] = {
  { "type",           openssl_cms_type           },
  { "content",        openssl_cms_content        },

  { "detached",       openssl_cms_detached       },
  { "export",         openssl_cms_export         },

  { "data",           openssl_cms_data           },
  { "digest_verify",  openssl_cms_digest_verify  },

  { "add_signers",    openssl_cms_add_signers    },
  { "get_signers",    openssl_cms_get_signers    },

  { "add_receipt",    openssl_cms_add_receipt    },
  { "sign_receipt",   openssl_cms_sign_receipt   },
  { "verify_receipt", openssl_cms_verify_receipt },

  { "final",          openssl_cms_final          },

  { "__tostring",     auxiliar_tostring          },
  { "__gc",           openssl_cms_free           },
  { NULL,             NULL                       }
};

/* int CMS_stream(unsigned char ***boundary, CMS_ContentInfo *cms); */
#endif

int
luaopen_cms(lua_State *L)
{
#ifndef OPENSSL_NO_CMS
  auxiliar_newclass(L, "openssl.cms", cms_ctx_funs);

  lua_newtable(L);
  luaL_setfuncs(L, R, 0);

#if !defined(OPENSSL_NO_COMP)
  lua_newtable(L);
  lua_pushliteral(L, "zlib");
  lua_rawseti(L, -2, 1);
#ifdef NID_rle_compression
  lua_pushliteral(L, "rle");
  lua_rawseti(L, -2, 1);
#endif
  lua_setfield(L, -2, "compression");
#endif

  lua_newtable(L);
  auxiliar_enumerate(L, -1, cms_flags);
  lua_setfield(L, -2, "flags");
#else
  lua_pushnil(L);
#endif
  return 1;
}
