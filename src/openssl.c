/***
Openssl binding for Lua, provide openssl full function in lua.

@module openssl
@usage
  openssl = require('openssl')
*/

#include "openssl.h"
#include <openssl/asn1.h>
#include <openssl/engine.h>
#include <openssl/opensslconf.h>
#include <openssl/ssl.h>

#include "private.h"
#ifndef OPENSSL_NO_CMS
#include <openssl/cms.h>
#endif

/***
get lua-openssl version
reports the version of the OpenSSL/LibreSSL library that is **actually loaded at
runtime**, not the one whose headers were used to build this module. Those two
differ more often than one expects (distro upgraded libcrypto without rebuilding,
cross compilation, the same .so dropped onto another box).
The 4th return value carries the structured form, including the build-time
version, so a script can tell whether the loaded library matches the headers.
@function version
@tparam[opt] boolean format result will be number when set true, or string
@treturn string|number lua-openssl version
@treturn string|number lua version
@treturn string|number openssl version, as reported by the loaded library
@treturn table|nil structured info (see table below), only when format is falsy
@usage
  local a, b, c, info = openssl.version()
  -- a="0.11.1"  b="Lua 5.1"  c="OpenSSL 3.6.5 29 Sep 2026"
  print(info.num >= 0x30000000 and "3.x" or "older")
*/
static int
openssl_version(lua_State *L)
{
  int num = lua_isnone(L, 1) ? 0 : auxiliar_checkboolean(L, 1);
  if (num) {
    lua_pushinteger(L, LOPENSSL_VERSION_NUM);
    lua_pushinteger(L, LUA_VERSION_NUM);
    lua_pushinteger(L, (lua_Integer)ossl_rt_version_num());
    return 3;
  } else {
    lua_pushstring(L, LOPENSSL_VERSION);
    lua_pushstring(L, LUA_VERSION);
    lua_pushstring(L, ossl_rt_version_text());

    /* Structured form, a new 4th return value: old code takes the first three
     * and is unaffected. */
    lua_createtable(L, 0, 17);
    {
      unsigned long rt = ossl_rt_version_num();
      unsigned long bt = (unsigned long)(
#if defined(LIBRESSL_VERSION_NUMBER)
        LIBRESSL_VERSION_NUMBER
#else
        OPENSSL_VERSION_NUMBER
#endif
      );

      lua_pushinteger(L, (lua_Integer)rt);
      lua_setfield(L, -2, "num");
      lua_pushinteger(L, (lua_Integer)bt);
      lua_setfield(L, -2, "build_num");

      /* Two layouts exist, so fields must be decoded according to the layout
       * the number was produced in (otherwise patch of 3.6.5 reads as 0), but
       * this split does **not** affect comparisons:
       *   3.0 and later 0xMNN00PP0 : 3rd field patch at bit4, no patchlevel/status
       *   before 3.0    0xMNNFFPPS : 3rd field patch at bit12, plus patchlevel and status
       * Both layouts order the same way (the high major.minor bytes dominate),
       * so comparing num directly is safe.
       * LibreSSL keeps the legacy layout even when its major is already 3. */
      {
        unsigned int major = (unsigned int)((rt >> 28) & 0xff);
        int new_layout = major >= 3 && !ossl_rt_is_libressl();
        lua_pushinteger(L, (lua_Integer)major);
        lua_setfield(L, -2, "major");
        lua_pushinteger(L, (lua_Integer)((rt >> 20) & 0xff));
        lua_setfield(L, -2, "minor");
        /* patch is always the third number as printed: 3.6.5 -> 5,
         * 1.0.2u -> 2. It sits in the FF byte (bit12) in the legacy layout and
         * at bit4 since 3.x, so its position differs.
         * patchlevel / status only carry meaning in the legacy layout:
         *   1.0.2u = 0x100020bf -> fix=02, patchlevel=0x0b (11th patch), status=0xf */
        if (new_layout) {
          lua_pushinteger(L, (lua_Integer)((rt >> 4) & 0xff));
          lua_setfield(L, -2, "patch");
          lua_pushinteger(L, 0);
          lua_setfield(L, -2, "patchlevel");
          lua_pushinteger(L, 0);
          lua_setfield(L, -2, "status");
        } else {
          lua_pushinteger(L, (lua_Integer)((rt >> 12) & 0xff));
          lua_setfield(L, -2, "patch");
          lua_pushinteger(L, (lua_Integer)((rt >> 4) & 0xff));
          lua_setfield(L, -2, "patchlevel");
          lua_pushinteger(L, (lua_Integer)(rt & 0xf));
          lua_setfield(L, -2, "status");
        }
      }

      lua_pushstring(L, ossl_rt_version_text());
      lua_setfield(L, -2, "text");
#if defined(LIBRESSL_VERSION_NUMBER)
      lua_pushliteral(L, "LibreSSL");
#else
      lua_pushliteral(L, "OpenSSL");
#endif
      lua_setfield(L, -2, "build_kind");
      lua_pushstring(L, ossl_rt_is_libressl() ? "LibreSSL" : "OpenSSL");
      lua_setfield(L, -2, "kind");

      lua_pushboolean(L, ossl_rt_is_libressl());
      lua_setfield(L, -2, "libressl");
      lua_pushboolean(L, ossl_rt_matches_build());
      lua_setfield(L, -2, "matches_build");
      /* 3.0 and later means the provider / generated-EVP world. LibreSSL may
       * carry a major of 3 or 4 while keeping the legacy API surface, so it is
       * never "3 plus" in the sense callers care about. */
      lua_pushboolean(L, ossl_rt_version_ge(0x30000000UL) && !ossl_rt_is_libressl());
      lua_setfield(L, -2, "is_3_plus");

      /* Tongsuo answers the version questions with the upstream strings (it is
       * a 3.5 fork), so its identity comes from its own OpenSSL_version() info
       * type -- see "Tongsuo detection" in private.h.  kind stays "OpenSSL"
       * there on purpose: that is what the library says about itself, and
       * scripts branching on kind must keep working.  Branch on info.tongsuo
       * instead, and read the vendor version out of tongsuo_text. */
      {
        const char *tongsuo = ossl_rt_tongsuo_text();
        lua_pushboolean(L, tongsuo != NULL);
        lua_setfield(L, -2, "tongsuo");
        if (tongsuo != NULL) {
          lua_pushstring(L, tongsuo);
          lua_setfield(L, -2, "tongsuo_text");
        }
      }

      /* Support floor: the oldest library this module builds against.  Same
       * numbers as README.md "Support floor", enforced by the #error in
       * private.h for the headers and by test/0.version.lua for the library
       * actually loaded.  Encoded in the runtime layout like num, so
       * `info.num >= info.floor` is a plain comparison. */
      lua_pushinteger(L, (lua_Integer)ossl_pack_version(LUAOPENSSL_FLOOR_MAJOR,
                                                       LUAOPENSSL_FLOOR_MINOR,
                                                       LUAOPENSSL_FLOOR_PATCH));
      lua_setfield(L, -2, "floor");
      lua_pushliteral(L, LUAOPENSSL_FLOOR_TEXT);
      lua_setfield(L, -2, "floor_text");
    }
    return 4;
  }
}

/* Turn text such as "3.6.5", "1.0.2" or "OpenSSL 3.6.5 29 Sep 2026" into a
 * version number. A non-numeric prefix is allowed, so the whole string returned
 * by openssl.version() can be passed in directly.
 * Returns 1 and writes *out on success, 0 on failure. */
static int
openssl_parse_version_string(const char *text, unsigned long long *out)
{
  unsigned int major = 0, minor = 0, patch = 0;
  const char *p = text;

  if (text == NULL) return 0;
  while (*p && (*p < '0' || *p > '9')) p++;
  if (*p == 0) return 0;
  if (sscanf(p, "%u.%u.%u", &major, &minor, &patch) < 2) return 0;

  /* major == 0 is allowed on purpose: ancient releases such as 0.9.8 must
   * remain comparable. */
  *out = ossl_pack_version(major, minor, patch);
  return 1;
}

/***
test whether the loaded OpenSSL/LibreSSL is at least a given version
Compares against the **runtime** library, so it keeps working when the module
was built against older headers than the library actually loaded.
Accepts either `(major, minor[, patch])` or a single `"major.minor[.patch]"`.
Comparing numerically is what callers should do instead of matching the version
string (`openssl.version():match("1.0.2")` breaks the moment a new release
renumbers something, and says nothing at all about the library actually loaded).
@function version_ge
@tparam integer|string major major version, or "M.N[.P]"
@tparam[opt=0] integer minor
@tparam[opt=0] integer patch
@treturn boolean
@usage
  if openssl.version_ge(1, 1, 1) then
    -- TLS 1.3 is available
  end
  if openssl.version_ge("3.0") then
    -- providers, EVP_MAC, ...
  end
*/
static int
openssl_version_ge(lua_State *L)
{
  unsigned long long want;

  if (lua_type(L, 1) == LUA_TSTRING) {
    if (!openssl_parse_version_string(lua_tostring(L, 1), &want))
      return luaL_error(L, "bad version string: %s", lua_tostring(L, 1));
  } else {
    unsigned int major = (unsigned int)luaL_checkinteger(L, 1);
    unsigned int minor = (unsigned int)luaL_optinteger(L, 2, 0);
    unsigned int patch = (unsigned int)luaL_optinteger(L, 3, 0);
    want = ossl_pack_version(major, minor, patch);
  }

  lua_pushboolean(L, (unsigned long long)ossl_rt_version_num() >= want);
  return 1;
}

/***
hex encode or decode string
@function hex
@tparam string str
@tparam[opt=true] boolean encode true to encode, false to decode
@treturn string
*/
static int openssl_hex(lua_State *L)
{
  size_t      l = 0;
  const char *s = luaL_checklstring(L, 1, &l);
  int         encode = lua_isnone(L, 2) ? 1 : lua_toboolean(L, 2);
  char       *h = NULL;

  if (l == 0) {
    lua_pushstring(L, "");
    return 1;
  }
  if (encode) {
    h = OPENSSL_malloc(2 * l + 1);
    l = bin2hex((const unsigned char *)s, h, l);
  } else {
    h = OPENSSL_malloc(l / 2 + 1);
    l = hex2bin(s, (unsigned char *)h, l);
  };
  lua_pushlstring(L, (const char *)h, l);
  OPENSSL_free(h);

  return 1;
}

/***
base64 encode or decode
@function base64
@tparam string|bio input
@tparam[opt=true] boolean encode true to encode, false to decode
@tparam[opt=true] boolean NO_NL default true without newline, false with newline
@treturn string
*/
static int openssl_base64(lua_State *L)
{
  BIO     *inp = load_bio_object(L, 1);
  int      encode = lua_isnone(L, 2) ? 1 : lua_toboolean(L, 2);
  int      nonl = lua_isnone(L, 3) ? BIO_FLAGS_BASE64_NO_NL
                                   : (lua_toboolean(L, 3) ? BIO_FLAGS_BASE64_NO_NL : 0);
  BIO     *b64 = BIO_new(BIO_f_base64());
  BIO     *out = BIO_new(BIO_s_mem());
  BUF_MEM *mem = { 0 };
  int      ret = 0;

  BIO_set_flags(b64, nonl);
  if (encode) {
    BIO_push(b64, out);
    BIO_get_mem_ptr(inp, &mem);
    BIO_write(b64, mem->data, mem->length);
    (void)BIO_flush(b64);
  } else {
    char inbuf[512];
    int  inlen;
    BIO_push(b64, inp);
    while ((inlen = BIO_read(b64, inbuf, 512)) > 0) BIO_write(out, inbuf, inlen);
    (void)BIO_flush(out);
  }

  BIO_get_mem_ptr(out, &mem);
  if (mem->length > 0) {
    lua_pushlstring(L, mem->data, mem->length);
    ret = 1;
  }
  BIO_free_all(b64);
  if (encode)
    BIO_free(inp);
  else
    BIO_free(out);
  return ret;
}

static void
list_callback(const OBJ_NAME *obj, void *arg)
{
  lua_State *L = (lua_State *)arg;
  int        idx = (int)lua_rawlen(L, -1);
  lua_pushstring(L, obj->name);
  lua_rawseti(L, -2, idx + 1);
}

/***
get method names
@function list
@tparam string type support 'cipher','digests','pkeys','comps'
@treturn table as array
*/
static int openssl_list(lua_State *L)
{
  static int options[] = { OBJ_NAME_TYPE_MD_METH,
                           OBJ_NAME_TYPE_CIPHER_METH,
#if !defined(LIBRESSL_VERSION_NUMBER) || LIBRESSL_VERSION_NUMBER < 0x30900000L
                           /* NOTE: libressl 4.0.0 */
                           OBJ_NAME_TYPE_PKEY_METH,
                           OBJ_NAME_TYPE_COMP_METH
#endif
  };
  static const char *names[] = { "digests",
                                 "ciphers",
#if !defined(LIBRESSL_VERSION_NUMBER) || LIBRESSL_VERSION_NUMBER < 0x30900000L
                                 "pkeys",
                                 "comps",
#endif
                                 NULL };
  int type = auxiliar_checkoption(L, 1, NULL, names, options);
  lua_createtable(L, 0, 0);
  OBJ_NAME_do_all_sorted(type, list_callback, L);
  return 1;
}

/***
get last or given error information

Most lua-openssl function or methods return nil or false when error or
failed, followed by string type error _reason_ and number type error _code_,
_code_ can pass to openssl.error() to get more error information.

@function error
@tparam[opt] number error default use ERR_get_error() return value
@treturn string reason
@treturn string library name
@treturn number errcode
@treturn string function name if available
@treturn boolean indicates whether a given error code is a fatal error
*/
static int openssl_error_string(lua_State *L)
{
  unsigned long  val = ERR_get_error();
  const char    *reason;
  if (val == 0) return 0;

  val = (unsigned long)luaL_optinteger(L, 1, val);

  /* ERR_reason_error_string() may return NULL; never push NULL as a string */
  reason = ERR_reason_error_string(val);
  lua_pushstring(L, reason ? reason : "UNKNOWN ERROR");
  lua_pushstring(L, ERR_lib_error_string(val));
  lua_pushinteger(L, val);

#if (OPENSSL_VERSION_NUMBER < 0x30000000L)
  lua_pushstring(L, ERR_func_error_string(val));
#else
  lua_pushnil(L);
#endif

#ifdef ERR_FATAL_ERROR
  lua_pushboolean(L, ERR_FATAL_ERROR(val));
#else
  lua_pushnil(L);
#endif

  return 5;
}

/***
Empties the current thread's error queue, helps reduce memory usage.
@function clear_error
@treturn nil always returns nil
*/
static int openssl_clear_error(lua_State *L)
{
  ERR_clear_error();
  return 0;
}

/***
Fetch all error strings from current thread's error queue, and empty the error queue.
@function errors
@treturn string
*/
static int openssl_errors(lua_State *L)
{
  int  ret = 0;
  BIO *out = BIO_new(BIO_s_mem());
  if (out) {
    BUF_MEM *mem;

    ERR_print_errors(out);
    BIO_get_mem_ptr(out, &mem);
    lua_pushlstring(L, mem->data, mem->length);
    BIO_free(out);

    ERR_clear_error();
    ret = 1;
  }
  return ret;
}

/***
mixes the num bytes at buf into the PRNG state.
@function rand_add
@tparam string seed data to seed random generator
@tparam number entropy the lower bound of an estimate of how much randomness is contained in buf,
measured in bytes.
@treturn boolean true if successful
@treturn[2] nil if error occurs
@treturn[2] string error message if error occurs
*/
static int
openssl_random_add(lua_State *L)
{
  size_t      num = 0;
  const void *buf = luaL_checklstring(L, 1, &num);
  double      entropy = luaL_optinteger(L, 2, num);

  RAND_add(buf, num, entropy);
  return 0;
}

/***
load rand seed from file
@function rand_load
@tparam[opt=nil] string file path to laod seed, default openssl management
@treturn boolean result
*/
static int
openssl_random_load(lua_State *L)
{
  const char *file = luaL_optstring(L, 1, NULL);
  char        buffer[MAX_PATH];
  int         ret = 0, len = luaL_optinteger(L, 2, 2048);

  if (file == NULL) file = RAND_file_name(buffer, sizeof buffer);
  ret = RAND_load_file(file, len);

  lua_pushboolean(L, ret);
  return 1;
}

/***
save rand seed to file
@function rand_write
@tparam[opt=nil] string file path to save seed, default openssl management
@treturn bool result
*/
static int
openssl_random_write(lua_State *L)
{
  const char *file = luaL_optstring(L, 1, NULL);
  char        buffer[MAX_PATH];
  int         ret = 0;

  if (file == NULL) file = RAND_file_name(buffer, sizeof buffer);
#ifndef OPENSSL_NO_EGD
  ret = RAND_egd(file);
  /* we try if the given filename is an EGD socket.
     if it is, we don't write anything back to the file.
   */
#endif
  if (ret != 1) ret = RAND_write_file(file);

  return openssl_pushresult(L, ret);
}

/***
get random generator state
@function rand_status
@treturn boolean true if PRNG is sufficiently seeded, false otherwise
*/
static int
openssl_random_status(lua_State *L)
{
  lua_pushboolean(L, RAND_status());
  return 1;
}

/***
get random bytes
@function random
@tparam number length
@treturn string
*/
static int openssl_random_bytes(lua_State *L)
{
  long length = luaL_checkint(L, 1);

  char *buffer = NULL;
  int   ret = 0;

  luaL_argcheck(L, length > 0, 1, "must greater than 0");

  buffer = malloc(length + 1);
  ret = RAND_bytes((byte *)buffer, length);
  if (ret == 1) {
    lua_pushlstring(L, buffer, length);
  }
  free(buffer);
  return ret == 1 ? 1 : openssl_pushresult(L, ret);
}

/***
get or set FIPS mode.

With no argument this is a query and always returns one boolean: `true` when FIPS
mode is on, `false` when it is off.

With an argument it switches FIPS mode on or off and returns `true`, or `nil`
plus an error message when the switch failed.

On OpenSSL 3.x there is no process-wide FIPS switch any more.  The query reports
whether the default property query carries `fips=yes`, and the setter adds or
removes that property, so a later operation gets served by the fips provider
(or fails because no provider can satisfy the query).  LibreSSL has no FIPS
mode at all: the query returns `false`, the setter returns
`nil, "FIPS mode is not supported by this OpenSSL build"`.
@function FIPS_mode
@tparam[opt] boolean fips true enable FIPS mode, false disable it; omit to query
@treturn boolean FIPS mode is on (query) or the switch succeeded (set)
@treturn[2] nil the switch failed
@treturn[2] string error message
@see openssl/evp.h:EVP_default_properties_is_fips_enabled
@see openssl/crypto.h:FIPS_mode
@usage
local on = openssl.FIPS_mode()       -- query, always one boolean
assert(openssl.FIPS_mode(true))      -- switch on, true or nil + error
*/
static int
openssl_fips_mode(lua_State *L)
{
  int on  = 0;
  int ret = 0;

  if (lua_isnone(L, 1)) {
    lua_pushboolean(L, ossl_fips_mode_get());
    return 1;
  }

  on  = auxiliar_checkboolean(L, 1);
  ret = ossl_fips_mode_set(on);
  if (ret < 0) {
    lua_pushnil(L);
    lua_pushstring(L, "FIPS mode is not supported by this OpenSSL build");
    return 2;
  }

  return openssl_pushresult(L, ret);
}

#ifndef OPENSSL_NO_CRYPTO_MDEBUG
/***
get memory leak report
@function mem_leaks
@treturn string memory leak report from OpenSSL
*/
static int
openssl_mem_leaks(lua_State *L)
{
  BIO     *bio = BIO_new(BIO_s_mem());
  BUF_MEM *mem;

  CRYPTO_mem_leaks(bio);
  BIO_get_mem_ptr(bio, &mem);
  lua_pushlstring(L, mem->data, mem->length);
  BIO_free(bio);
  return 1;
}
#endif

/***
probe which algorithms the loaded library really offers

Every field is answered by asking the library -- `EVP_get_cipherbyname()`,
`EVP_get_digestbyname()`, `OBJ_txt2nid()` -- never by comparing version
numbers, so a build configured `no-rc2` (or a cipher only an engine provides)
is described correctly.  This is how to ask "can I use SM4 here?" without
arguing with a message: `cipher.get()` / `digest.get()` answer `nil, message,
why` with why "absent" or "unknown" for a name this build has no
implementation for or does not know at all (see openssl_algorithm_get()).

The set is deliberately small: the 国密 algorithms and the two weak ciphers
vendors disagree about.  Everything else goes through `cipher.get()` /
`digest.get()` as before.

@function features
@treturn table boolean per algorithm, see the fields below
@field sm2 true when the SM2 algorithm object is known (`OBJ_txt2nid("SM2")`)
@field sm3 true when the SM3 digest is available
@field sm4 true when the SM4 cipher is available (`EVP_get_cipherbyname("sm4-ecb")`)
@field rc2 true when the RC2 cipher is available; false on Tongsuo and on any build configured `no-rc2`
@field rc4 true when the RC4 cipher is available
@see openssl/evp.h:EVP_get_cipherbyname
@usage
  local f = openssl.features()
  if f.sm4 then
    local c = openssl.cipher.get("sm4-cbc")
  end
  if not f.rc2 then
    -- Tongsuo, or an OpenSSL built with --no-rc2
  end
*/
static int
openssl_features(lua_State *L)
{
  lua_createtable(L, 0, 5);

  lua_pushboolean(L, ossl_rt_has_object("SM2"));
  lua_setfield(L, -2, "sm2");
  lua_pushboolean(L, ossl_rt_has_digest("sm3"));
  lua_setfield(L, -2, "sm3");
  lua_pushboolean(L, ossl_rt_has_cipher("sm4-ecb"));
  lua_setfield(L, -2, "sm4");
  lua_pushboolean(L, ossl_rt_has_cipher("rc2-ecb"));
  lua_setfield(L, -2, "rc2");
  lua_pushboolean(L, ossl_rt_has_cipher("rc4"));
  lua_setfield(L, -2, "rc4");

  return 1;
}

/***
get openssl engine object
@function engine
@tparam string engine_id
@treturn openssl.engine
*/
static const luaL_Reg eay_functions[] = {
  { "version",     openssl_version       },
  { "version_ge",  openssl_version_ge    },
  { "features",    openssl_features      },
  { "list",        openssl_list          },
  { "hex",         openssl_hex           },
  { "base64",      openssl_base64        },
#ifndef OPENSSL_NO_CRYPTO_MDEBUG
  { "mem_leaks",   openssl_mem_leaks     },
#endif
  { "rand_status", openssl_random_status },
  { "rand_add",    openssl_random_add    },
  { "rand_load",   openssl_random_load   },
  { "rand_write",  openssl_random_write  },
  { "random",      openssl_random_bytes  },

  { "clear_error", openssl_clear_error   },
  { "error",       openssl_error_string  },
  { "errors",      openssl_errors        },
#ifndef OPENSSL_NO_ENGINE
  { "engine",      openssl_engine        },
#endif
  { "FIPS_mode",   openssl_fips_mode     },

  { NULL,          NULL                  }
};

#if defined(OPENSSL_THREADS) && \
    (OPENSSL_VERSION_NUMBER < 0x10100000L || defined(LIBRESSL_VERSION_NUMBER))
void CRYPTO_thread_setup(void);
void CRYPTO_thread_cleanup(void);
#endif

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#include <stdatomic.h>
static atomic_int _guard = 0;
#else
static volatile int _guard = 0;
#endif

static void
openssl_finalize(void)
{
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
  if (atomic_fetch_add_explicit(&_guard, -1, memory_order_relaxed) != 1) return;
#else
  if (--_guard == 1) return;
#endif

#if (OPENSSL_VERSION_NUMBER < 0x30000000L || defined(LIBRESSL_VERSION_NUMBER))
#if !defined(LIBRESSL_VERSION_NUMBER)
  FIPS_mode_set(0);
#endif

  CONF_modules_unload(1);

#if (OPENSSL_VERSION_NUMBER < 0x10100000L || defined(LIBRESSL_VERSION_NUMBER))
  OBJ_cleanup();
  EVP_cleanup();
#ifndef OPENSSL_NO_ENGINE
  ENGINE_cleanup();
#endif

  CRYPTO_cleanup_all_ex_data();
  ERR_remove_thread_state(NULL);
  RAND_cleanup();
  ERR_free_strings();
#if !defined(OPENSSL_NO_COMP) && !defined(LIBRESSL_VERSION_NUMBER)
  COMP_zlib_cleanup();
#endif

  CRYPTO_THREADID_set_callback(NULL);
  CRYPTO_set_locking_callback(NULL);

#if defined(OPENSSL_THREADS)
  CRYPTO_thread_cleanup();
#endif

  CONF_modules_free();

#endif /* (OPENSSL_VERSION_NUMBER < 0x10100000L || defined(LIBRESSL_VERSION_NUMBER) */

#ifndef OPENSSL_NO_CRYPTO_MDEBUG
#if !(defined(OPENSSL_NO_STDIO) || defined(OPENSSL_NO_FP_API))
#if defined(LIBRESSL_VERSION_NUMBER) || OPENSSL_VERSION_NUMBER < 0x10101000L
  CRYPTO_mem_leaks_fp(stderr);
#else
  if (CRYPTO_mem_leaks_fp(stderr) != 1) {
    fprintf(stderr,
            "Please report a bug on https://github.com/zhaozg/lua-openssl."
            "And if can, please provide a reproduce method and minimal code.\n"
            "\n\tThank You.");
  }
#endif
#endif /* OPENSSL_NO_STDIO or OPENSSL_NO_FP_API */
#endif /* OPENSSL_NO_CRYPTO_MDEBUG */
#else


#endif
}

static void
openssl_initialize()
{
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
  if (atomic_fetch_add_explicit(&_guard, 1, memory_order_relaxed) > 0) return;
#else
  if (++_guard > 0) return;
#endif


#if (OPENSSL_VERSION_NUMBER < 0x30000000L || defined(LIBRESSL_VERSION_NUMBER))
  atexit(openssl_finalize);

#if (OPENSSL_VERSION_NUMBER < 0x10100000L || defined(LIBRESSL_VERSION_NUMBER))
  CRYPTO_thread_setup();

  OpenSSL_add_all_ciphers();
  OpenSSL_add_all_digests();
  SSL_library_init();

  ERR_load_crypto_strings();
#else
  OPENSSL_init_ssl(OPENSSL_INIT_ENGINE_ALL_BUILTIN |
                   OPENSSL_INIT_ENGINE_OPENSSL |
                   OPENSSL_INIT_LOAD_CRYPTO_STRINGS |
                   OPENSSL_INIT_LOAD_SSL_STRINGS |
                   OPENSSL_INIT_ADD_ALL_CIPHERS |
                   OPENSSL_INIT_ADD_ALL_DIGESTS,
                   NULL);
#endif

  ERR_load_ERR_strings();
  ERR_load_EVP_strings();

  ERR_load_SSL_strings();
  ERR_load_BN_strings();
#ifndef OPENSSL_NO_CMS
  ERR_load_CMS_strings();
#endif

#if (OPENSSL_VERSION_NUMBER < 0x10100000L || defined(LIBRESSL_VERSION_NUMBER))
#ifndef OPENSSL_NO_ENGINE
  ENGINE_load_openssl();
#endif
#endif

  ENGINE_load_builtin_engines();

  RAND_seed(LOPENSSL_VERSION LUA_VERSION OPENSSL_VERSION_TEXT,
            sizeof(LOPENSSL_VERSION LUA_VERSION OPENSSL_VERSION_TEXT));
#else
  OPENSSL_init_ssl(OPENSSL_INIT_ENGINE_ALL_BUILTIN |
#if defined (OPENSSL_INIT_ENGINE_OPENSSL)
                   OPENSSL_INIT_ENGINE_OPENSSL |
#endif
                   OPENSSL_INIT_LOAD_CRYPTO_STRINGS |
                   OPENSSL_INIT_LOAD_SSL_STRINGS |
                   OPENSSL_INIT_ADD_ALL_CIPHERS |
                   OPENSSL_INIT_ADD_ALL_DIGESTS,
                   NULL);
#endif

#ifdef LOAD_ENGINE_CUSTOM
  LOAD_ENGINE_CUSTOM
#endif
}

#ifndef LUA_RIDX_MAINTHREAD
#define LUA_RIDX_MAINTHREAD 1
#endif
lua_State *openssl_mainthread(lua_State *L)
{
  lua_rawgeti(L, LUA_REGISTRYINDEX, LUA_RIDX_MAINTHREAD);
  lua_State *mainL = lua_tothread(L, -1);
  lua_pop(L, 1);
  return mainL ? mainL : L;
}

LUALIB_API int
luaopen_openssl(lua_State *L)
{
  openssl_initialize();

  lua_newtable(L);

  luaL_setfuncs(L, eay_functions, 0);

#if !defined(LIBRESSL_VERSION_NUMBER) || LIBRESSL_VERSION_NUMBER < 0x30900000L
  /* NOTE: refactor lhash/conf module */
  openssl_register_lhash(L);
#endif

#ifndef OPENSSL_NO_ENGINE
  openssl_register_engine(L);
#endif

  luaopen_bio(L);
  lua_setfield(L, -2, "bio");

  luaopen_asn1(L);
  lua_setfield(L, -2, "asn1");

  luaopen_digest(L);
  lua_setfield(L, -2, "digest");

  luaopen_cipher(L);
  lua_setfield(L, -2, "cipher");

  luaopen_hmac(L);
  lua_setfield(L, -2, "hmac");

#if (OPENSSL_VERSION_NUMBER >= 0x30000000L) && !defined(LIBRESSL_VERSION_NUMBER)
  luaopen_mac(L);
  lua_setfield(L, -2, "mac");
  luaopen_param(L);
  lua_setfield(L, -2, "param");
  luaopen_provider(L);
  lua_setfield(L, -2, "provider");
#endif
  luaopen_kdf(L);
  lua_setfield(L, -2, "kdf");

  luaopen_pkey(L);
  lua_setfield(L, -2, "pkey");

#ifdef EVP_PKEY_EC
  luaopen_ec(L);
  lua_setfield(L, -2, "ec");
#endif

  luaopen_x509(L);
  lua_setfield(L, -2, "x509");

  luaopen_pkcs7(L);
  lua_setfield(L, -2, "pkcs7");

  luaopen_pkcs12(L);
  lua_setfield(L, -2, "pkcs12");

  luaopen_ocsp(L);
  lua_setfield(L, -2, "ocsp");

#ifdef OPENSSL_HAVE_TS
  /* timestamp handling */
  luaopen_ts(L);
  lua_setfield(L, -2, "ts");
#endif

  luaopen_cms(L);
  lua_setfield(L, -2, "cms");

  luaopen_ssl(L);
  lua_setfield(L, -2, "ssl");

#if (OPENSSL_VERSION_NUMBER >= 0x30000000L) && !defined(LIBRESSL_VERSION_NUMBER)
  /* Register PQC TLS integration methods into ssl.ctx */
  lua_getfield(L, -1, "ssl");
  luaopen_ssl_pqc(L);
  lua_pop(L, 1);
#endif

  /* third part */
  luaopen_bn(L);
  lua_setfield(L, -2, "bn");

  luaopen_rsa(L);
  lua_setfield(L, -2, "rsa");
  luaopen_dsa(L);
  lua_setfield(L, -2, "dsa");
  luaopen_dh(L);
  lua_setfield(L, -2, "dh");

#ifndef OPENSSL_NO_SRP
  luaopen_srp(L);
  lua_setfield(L, -2, "srp");
#endif

#ifdef ENABLE_OPENSSL_GLOBAL
  lua_pushvalue(L, -1);
  lua_setglobal(L, "openssl");
#endif

  return 1;
}
