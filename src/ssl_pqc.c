/**
 * ssl_pqc module - Post-Quantum Cryptography TLS Integration
 *
 * Provides SSL/TLS context methods for configuring PQC signature algorithms
 * and KEM groups for TLS 1.3 handshakes, including hybrid key exchange.
 *
 * This module extends the ssl.ctx object with PQC-specific configuration
 * methods, conditionally compiled when OpenSSL 3.x has PQC provider support.
 *
 * Group and signature names are the ones the *TLS* layer knows, which are not
 * the EVP names: "MLKEM768" is a group, "ML-KEM-768" is a key type.  Every
 * name goes through SSL_CTX_set1_groups_list() / SSL_CTX_set1_sigalgs_list()
 * before it is used or listed, so ssl.list_pqc_algorithms() tells the truth
 * about the current build rather than about a hardcoded table.
 *
 * @module ssl.pqc
 * @usage
 *   local ssl = require('openssl').ssl
 *   local ctx = ssl.ctx_new('TLS')
 *
 *   -- Set PQC signature algorithms for TLS 1.3
 *   ctx:set_pqc_sigalgs("ML-DSA-44", "ML-DSA-65")
 *
 *   -- Set PQC KEM groups (pure and hybrid)
 *   ctx:set_pqc_groups("MLKEM768", "X25519MLKEM768")
 *
 *   -- What does this build actually support?
 *   local algs = ssl.list_pqc_algorithms()
 */

#include "openssl.h"
#include "private.h"
#include "pkey/pkey.h"
#include <openssl/ssl.h>
#include <openssl/evp.h>

/* ========================================================================
 * Compatibility: SSL_CTX_set1_sigalgs_list / SSL_CTX_set1_groups_list
 *
 * These functions are available in OpenSSL 1.1.0+ and LibreSSL 3.x+.
 * For older versions, we provide stub implementations that return error.
 * ======================================================================== */

#if (OPENSSL_VERSION_NUMBER < 0x30000000L) || defined(LIBRESSL_VERSION_NUMBER)
/* Stub: no sigalgs/groups list support before OpenSSL 1.1.0 */
static int
ssl_pqc_set_sigalgs_list(SSL_CTX *ctx, const char *sigalgs)
{
    (void)ctx;
    (void)sigalgs;
    return 0; /* not supported */
}

static int
ssl_pqc_set_groups_list(SSL_CTX *ctx, const char *groups)
{
    (void)ctx;
    (void)groups;
    return 0; /* not supported */
}
#else
#include <openssl/core_names.h>

#define ssl_pqc_set_sigalgs_list SSL_CTX_set1_sigalgs_list
#define ssl_pqc_set_groups_list  SSL_CTX_set1_groups_list

/* ========================================================================
 * Candidate name tables
 *
 * Every entry below is a *candidate*: it is checked against the TLS layer
 * before it is used or reported (see ssl_pqc_group_accepted() below).  A
 * spelling this OpenSSL does not know is simply dropped, instead of being
 * passed on and rejected later.
 *
 * Two name spaces are involved and they are not interchangeable: EVP key
 * types are hyphenated ("ML-KEM-768"), TLS group names are compact
 * ("MLKEM768").  SSL_CTX_set1_groups_list() only takes the second, which is
 * why the entries here are spelled the way the TLS layer wants them.
 * ======================================================================== */

/**
 * PQC signature algorithm names for TLS 1.3.
 * These algorithms hash internally and need no separate digest.
 */
static const char *pqc_sig_algs[] = {
    /* ML-DSA (FIPS 204).  TLS accepts both the hyphenated and the compact
     * spelling; the hyphenated one is the registered short name. */
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    /* SLH-DSA (FIPS 205): present in upstream OpenSSL 3.5, not in Tongsuo
     * 8.5.0.  Kept as candidates -- the probe decides whether they exist. */
    "SLH-DSA-SHA2-128S",
    "SLH-DSA-SHA2-128F",
    "SLH-DSA-SHA2-192S",
    "SLH-DSA-SHA2-192F",
    "SLH-DSA-SHA2-256S",
    "SLH-DSA-SHA2-256F",
    "SLH-DSA-SHAKE-128S",
    "SLH-DSA-SHAKE-128F",
    "SLH-DSA-SHAKE-192S",
    "SLH-DSA-SHAKE-192F",
    "SLH-DSA-SHAKE-256S",
    "SLH-DSA-SHAKE-256F",
    /* Old OQS provider names, for builds that load oqsprovider */
    "DILITHIUM2",
    "DILITHIUM3",
    "DILITHIUM5",
    "FALCON512",
    "FALCON1024",
    "SPHINCS+-SHA256-128S",
    "SPHINCS+-SHA256-256F",
    "SPHINCS+-SHAKE256-128S",
    "SPHINCS+-SHAKE256-256F",
    NULL
};

/**
 * Pure ML-KEM groups, no classical component.
 */
static const char *pqc_kem_groups[] = {
    /* ML-KEM (FIPS 203) */
    "MLKEM512",
    "MLKEM768",
    "MLKEM1024",
    /* Old OQS provider names */
    "KYBER512",
    "KYBER768",
    "KYBER1024",
    NULL
};

/**
 * Hybrid groups: ML-KEM combined with a classical key exchange.
 */
static const char *pqc_hybrid_groups[] = {
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    /* 国密 hybrid group, Tongsuo 8.5.0 */
    "curveSM2MLKEM768",
    NULL
};

/* ========================================================================
 * Name probes
 *
 * "Is this PQC algorithm available" has to be answered by the layer that
 * will eventually consume the name.  A keygen probe (EVP_PKEY_keygen_init)
 * says yes for "ML-KEM-768" -- a fine EVP key type -- and the TLS group
 * list then rejects that very string, so the tables used to advertise names
 * that every set_* call refused (ROADMAP R-11).  Ask
 * SSL_CTX_set1_groups_list() / SSL_CTX_set1_sigalgs_list() on a throwaway
 * context instead: what they take is usable by definition, what they refuse
 * is not.
 *
 * Each call costs a temporary SSL_CTX and a table walk, and the answers
 * change only with the provider configuration, so no cache is kept.
 * ======================================================================== */
static int
ssl_pqc_group_accepted(const char *name)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    int ok;

    if (ctx == NULL)
        return 0;

    ERR_clear_error();
    ok = ssl_pqc_set_groups_list(ctx, name) > 0 ? 1 : 0;
    SSL_CTX_free(ctx);
    /* A refused name is the normal case while filling a list from the
     * candidates; do not leave that in the error queue. */
    ERR_clear_error();
    return ok;
}

static int
ssl_pqc_sigalg_accepted(const char *name)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    int ok;

    if (ctx == NULL)
        return 0;

    ERR_clear_error();
    ok = ssl_pqc_set_sigalgs_list(ctx, name) > 0 ? 1 : 0;
    SSL_CTX_free(ctx);
    ERR_clear_error();
    return ok;
}

/* ========================================================================
 * Helper: build a colon-separated list of the names the TLS layer accepts.
 *
 * is_group picks the probe: 1 for groups, 0 for signature algorithms.
 * Returns a newly allocated string (caller must OPENSSL_free), or NULL when
 * nothing from the candidates was accepted.
 * ======================================================================== */
static char *
build_available_list(lua_State *L, const char *candidates[], int from_lua_args,
                     int is_group)
{
    int (*accepted)(const char *) = is_group ? ssl_pqc_group_accepted
                                             : ssl_pqc_sigalg_accepted;
    BIO *bio = BIO_new(BIO_s_mem());
    int count = 0;
    int i;

    if (bio == NULL)
        return NULL;

    if (from_lua_args) {
        /* Build list from Lua arguments (vararg) */
        int n = lua_gettop(L);
        for (i = 1; i <= n; i++) {
            const char *name = luaL_checkstring(L, i);
            if (accepted(name)) {
                if (count > 0)
                    BIO_printf(bio, ":");
                BIO_printf(bio, "%s", name);
                count++;
            }
        }
    } else {
        /* Build list from static table, checking availability */
        for (i = 0; candidates[i] != NULL; i++) {
            if (accepted(candidates[i])) {
                if (count > 0)
                    BIO_printf(bio, ":");
                BIO_printf(bio, "%s", candidates[i]);
                count++;
            }
        }
    }

    if (count == 0) {
        BIO_free(bio);
        return NULL;
    }

    {
        BUF_MEM *mem;
        BIO_get_mem_ptr(bio, &mem);
        char *result = OPENSSL_malloc(mem->length + 1);
        if (result) {
            memcpy(result, mem->data, mem->length);
            result[mem->length] = '\0';
        }
        BIO_free(bio);
        return result;
    }
}

/* ========================================================================
 * Sets the signature algorithms for TLS 1.3 handshake to include
 * PQC algorithms. Accepts a list of algorithm names as varargs.
 * If no arguments given, auto-detects and enables all available
 * PQC signature algorithms.
 *
 * A name the TLS layer does not accept (a typo, or an algorithm this
 * OpenSSL does not have) is dropped; when nothing is left the call
 * returns nil and a message instead of silently configuring nothing.
 *
 * Usage from Lua:
 *   ctx:set_pqc_sigalgs("ML-DSA-44", "ML-DSA-65")
 *   ctx:set_pqc_sigalgs()  -- auto-detect all available
 *
 * @function set_pqc_sigalgs
 * @tparam ssl.ctx ctx SSL context object
 * @tparam[opt] string ... PQC signature algorithm names (vararg)
 * @treturn boolean true on success
 * @treturn[2] nil on failure
 * @treturn[2] string error message
 * @see openssl/ssl.h:SSL_CTX_set1_sigalgs_list
 * @usage
 *   local ctx = ssl.ctx_new('TLS')
 *   if ctx:set_pqc_sigalgs("ML-DSA-44") then
 *     print("ML-DSA-44 configured for TLS")
 *   end
 * ======================================================================== */
static int
openssl_ssl_ctx_set_pqc_sigalgs(lua_State *L)
{
    SSL_CTX *ctx = CHECK_OBJECT(1, SSL_CTX, "openssl.ssl_ctx");
    char *sigalgs_list = NULL;
    int ret;

    /* Remove ctx from stack, leaving only algorithm names */
    lua_remove(L, 1);

    if (lua_gettop(L) == 0) {
        /* No arguments: auto-detect all available PQC signature algorithms */
        sigalgs_list = build_available_list(L, pqc_sig_algs, 0, 0);
    } else {
        /* Use user-specified algorithm names */
        sigalgs_list = build_available_list(L, NULL, 1, 0);
    }

    if (sigalgs_list == NULL) {
        lua_pushnil(L);
        lua_pushstring(L, "No PQC signature algorithms available");
        return 2;
    }

    ret = ssl_pqc_set_sigalgs_list(ctx, sigalgs_list);
    OPENSSL_free(sigalgs_list);

    if (ret != 1) {
        lua_pushnil(L);
        lua_pushstring(L, "Failed to set PQC signature algorithms");
        return 2;
    }

    lua_pushboolean(L, 1);
    return 1;
}

/* ========================================================================
 * openssl_ssl_ctx_set_pqc_groups - Configure PQC KEM groups
 * Sets the supported groups (key exchange curves) for TLS handshake
 * to include PQC KEM algorithms. Accepts a list of group names as varargs.
 * If no arguments given, auto-detects and enables all available
 * PQC KEM groups.
 *
 * Group names are the TLS spellings ("MLKEM768"), not the EVP key type
 * names ("ML-KEM-768"); see ssl.list_pqc_algorithms().  Names the TLS layer
 * refuses are dropped, and nothing left means nil plus a message.
 * Usage from Lua:
 *   ctx:set_pqc_groups("MLKEM768", "X25519MLKEM768")
 *   ctx:set_pqc_groups()  -- auto-detect all available
 *
 * @function set_pqc_groups
 * @tparam ssl.ctx ctx SSL context object
 * @tparam[opt] string ... PQC KEM group names (vararg)
 * @treturn boolean true on success
 * @treturn[2] nil on failure
 * @treturn[2] string error message
 * @see openssl/ssl.h:SSL_CTX_set1_groups_list
 * @usage
 *   local ctx = ssl.ctx_new('TLS')
 *   if ctx:set_pqc_groups("MLKEM768") then
 *     print("MLKEM768 configured for TLS key exchange")
 *   end
 * ======================================================================== */
static int
openssl_ssl_ctx_set_pqc_groups(lua_State *L)
{
    SSL_CTX *ctx = CHECK_OBJECT(1, SSL_CTX, "openssl.ssl_ctx");
    char *groups_list = NULL;
    int ret;

    /* Remove ctx from stack, leaving only group names */
    lua_remove(L, 1);

    if (lua_gettop(L) == 0) {
        /* No arguments: auto-detect all available PQC KEM groups */
        groups_list = build_available_list(L, pqc_kem_groups, 0, 1);
    } else {
        /* Use user-specified group names */
        groups_list = build_available_list(L, NULL, 1, 1);
    }
    if (groups_list == NULL) {
        lua_pushnil(L);
        lua_pushnil(L);
        lua_pushstring(L, "No PQC KEM groups available");
        return 2;
    }

    ret = ssl_pqc_set_groups_list(ctx, groups_list);
    OPENSSL_free(groups_list);

    if (ret != 1) {
        lua_pushnil(L);
        lua_pushstring(L, "Failed to set PQC KEM groups");
        return 2;
    }

    lua_pushboolean(L, 1);
    return 1;
}

/* ========================================================================
 * openssl_ssl_ctx_set_pqc_hybrid_groups - Configure hybrid PQC+traditional groups
 *
 * Sets the supported groups to include hybrid key exchange groups
 * (e.g., X25519MLKEM768, SecP256r1MLKEM768). These groups combine
 * a traditional key exchange with a PQC KEM for hybrid security.
 *
 * Usage from Lua:
 *   ctx:set_pqc_hybrid_groups("X25519MLKEM768", "SecP256r1MLKEM768")
 *   ctx:set_pqc_hybrid_groups()  -- auto-detect all available hybrid groups
 *
 * @function set_pqc_hybrid_groups
 * @tparam ssl.ctx ctx SSL context object
 * @tparam[opt] string ... Hybrid group names (vararg)
 * @treturn boolean true on success
 * @treturn[2] nil on failure
 * @treturn[2] string error message
 * @see openssl/ssl.h:SSL_CTX_set1_groups_list
 * @usage
 *   local ctx = ssl.ctx_new('TLS')
 *   if ctx:set_pqc_hybrid_groups("X25519MLKEM768") then
 *     print("Hybrid X25519MLKEM768 configured")
 *   end
 * ======================================================================== */
static int
openssl_ssl_ctx_set_pqc_hybrid_groups(lua_State *L)
{
    SSL_CTX *ctx = CHECK_OBJECT(1, SSL_CTX, "openssl.ssl_ctx");
    char *groups_list = NULL;
    int ret;

    /* Remove ctx from stack, leaving only group names */
    lua_remove(L, 1);

    if (lua_gettop(L) == 0) {
        /* No arguments: auto-detect all available hybrid groups */
        groups_list = build_available_list(L, pqc_hybrid_groups, 0, 1);
    } else {
        /* Use user-specified group names */
        groups_list = build_available_list(L, NULL, 1, 1);
    }

    if (groups_list == NULL) {
        lua_pushnil(L);
        lua_pushnil(L);
        lua_pushstring(L, "No hybrid PQC groups available");
        return 2;
    }

    ret = ssl_pqc_set_groups_list(ctx, groups_list);
    OPENSSL_free(groups_list);

    if (ret != 1) {
        lua_pushnil(L);
        lua_pushstring(L, "Failed to set hybrid PQC groups");
        return 2;
    }

    lua_pushboolean(L, 1);
    return 1;
}

/* ========================================================================
 * openssl_ssl_ctx_available_pqc_sigalgs - List usable PQC signature algs
 *
 * Returns the PQC signature algorithms this build can use in TLS 1.3.
 *
 * Named available_pqc_sigalgs and not get_pqc_sigalgs: OpenSSL has no API to
 * read the sigalgs list back off an SSL_CTX (SSL_CTX_get0_sigalgs does not
 * exist; SSL_get1_groups only covers a connection's group list), so this
 * cannot answer "what did I configure on this ctx".  It answers "what can I
 * configure here", which is the question the tables can answer truthfully.
 *
 * Usage from Lua:
 *   local sigalgs = ctx:available_pqc_sigalgs()
 *
 * @function available_pqc_sigalgs
 * @tparam ssl.ctx ctx SSL context object (only for the row itself; availability
 *                        is a property of the provider configuration)
 * @treturn table array of PQC signature algorithm names accepted by TLS
 * @usage
 *   local ctx = ssl.ctx_new('TLS')
 *   local algs = ctx:available_pqc_sigalgs()
 * ======================================================================== */
static int
openssl_ssl_ctx_available_pqc_sigalgs(lua_State *L)
{
    SSL_CTX *ctx = CHECK_OBJECT(1, SSL_CTX, "openssl.ssl_ctx");
    int i, idx = 1;

    (void)ctx;
    lua_newtable(L);
    for (i = 0; pqc_sig_algs[i] != NULL; i++) {
        if (ssl_pqc_sigalg_accepted(pqc_sig_algs[i])) {
            lua_pushstring(L, pqc_sig_algs[i]);
            lua_rawseti(L, -2, idx++);
        }
    }
    return 1;
}

/* ========================================================================
 * openssl_ssl_ctx_available_pqc_groups - List usable PQC KEM groups
 *
 * Returns the PQC KEM groups (pure and hybrid) this build can use in TLS
 * 1.3.  Same naming note as available_pqc_sigalgs().
 *
 * Usage from Lua:
 *   local groups = ctx:available_pqc_groups()
 *
 * @function available_pqc_groups
 * @tparam ssl.ctx ctx SSL context object (only for the row itself)
 * @treturn table array of PQC group names accepted by TLS
 * @usage
 *   local ctx = ssl.ctx_new('TLS')
 *   local groups = ctx:available_pqc_groups()
 * ======================================================================== */
static int
openssl_ssl_ctx_available_pqc_groups(lua_State *L)
{
    SSL_CTX *ctx = CHECK_OBJECT(1, SSL_CTX, "openssl.ssl_ctx");
    const char **tables[2];
    int t, i, idx = 1;

    (void)ctx;
    lua_newtable(L);
    tables[0] = pqc_kem_groups;
    tables[1] = pqc_hybrid_groups;
    for (t = 0; t < 2; t++) {
        for (i = 0; tables[t][i] != NULL; i++) {
            if (ssl_pqc_group_accepted(tables[t][i])) {
                lua_pushstring(L, tables[t][i]);
                lua_rawseti(L, -2, idx++);
            }
        }
    }
    return 1;
}

/* ========================================================================
 * openssl_ssl_ctx_is_pqc_available - Check if PQC is available
 *
 * With no argument: is any PQC signature algorithm or group usable here.
 * With a name: is that one name usable, as a TLS group or as a TLS signature
 * algorithm.
 *
 * Registered twice: as ssl.is_pqc_available(name) and as the ctx method
 * ctx:is_pqc_available(name).  The ctx takes no part in the answer (provider
 * configuration decides that), but the method form puts the object at stack
 * index 1, so the name has to be looked for at index 2 when the first argument
 * is an ssl.ctx -- reading index 1 unconditionally made the method form
 * answer the *general* question and silently ignore its argument
 * (ROADMAP R-11).
 *
 * Usage from Lua:
 *   if ctx:is_pqc_available() then ... end
 *   if ctx:is_pqc_available("ML-DSA-44") then ... end
 *   if ssl.is_pqc_available("MLKEM768") then ... end
 *
 * @function is_pqc_available
 * @tparam[opt] string alg_name specific TLS group or sigalg name to check
 * @treturn boolean true when the algorithm (or, without argument, any PQC
 *                  algorithm) is usable in TLS
 * @usage
 *   local ssl = require('openssl').ssl
 *   if ssl.is_pqc_available() then
 *     print("PQC is available!")
 *   end
 *   if ssl.is_pqc_available("ML-DSA-44") then
 *     print("ML-DSA-44 is available!")
 *   end
 * ======================================================================== */
static int
openssl_ssl_ctx_is_pqc_available(lua_State *L)
{
    const char *alg = NULL;

    /* Method form: ctx:is_pqc_available(name) -> the object sits at index 1. */
    if (openssl_getclass(L, "openssl.ssl_ctx", 1) != NULL) {
        if (lua_gettop(L) >= 2)
            alg = lua_tostring(L, 2);
    } else {
        alg = lua_tostring(L, 1);
    }

    if (alg) {
        /* A name is usable when TLS takes it as a group or as a sigalg. */
        lua_pushboolean(L, ssl_pqc_group_accepted(alg) ||
                             ssl_pqc_sigalg_accepted(alg));
        return 1;
    }

    /* No name: is anything PQC usable here? */
    {
        const char **tables[3];
        int t, i;

        tables[0] = pqc_sig_algs;
        tables[1] = pqc_kem_groups;
        tables[2] = pqc_hybrid_groups;
        for (t = 0; t < 3; t++) {
            for (i = 0; tables[t][i] != NULL; i++) {
                if (t == 0 ? ssl_pqc_sigalg_accepted(tables[t][i])
                           : ssl_pqc_group_accepted(tables[t][i])) {
                    lua_pushboolean(L, 1);
                    return 1;
                }
            }
        }
    }

    lua_pushboolean(L, 0);
    return 1;
}

/* ========================================================================
 * openssl_ssl_ctx_list_pqc_algorithms - List available PQC algorithms
 *
 * Returns the PQC algorithms the TLS layer of this build accepts: the
 * signature algorithm names and the group names, pure and hybrid together.
 * Every name reported here is one that set_pqc_sigalgs() / set_pqc_groups()
 * will accept -- both sides go through the same probe.
 *
 * Usage from Lua:
 *   local algs = ssl.list_pqc_algorithms()
 *   -- algs.sigalgs = { "ML-DSA-44", "ML-DSA-65", ... }
 *   -- algs.groups  = { "MLKEM768", "X25519MLKEM768", ... }
 *
 * @function list_pqc_algorithms
 * @treturn table Table with 'sigalgs' and 'groups' arrays
 * @usage
 *   local ssl = require('openssl').ssl
 *   local algs = ssl.list_pqc_algorithms()
 *   for _, alg in ipairs(algs.sigalgs) do
 *     print("Signature: " .. alg)
 *   end
 *   for _, grp in ipairs(algs.groups) do
 *     print("Group: " .. grp)
 *   end
 * ======================================================================== */
static int
openssl_ssl_ctx_list_pqc_algorithms(lua_State *L)
{
    const char **tables[2];
    int t, i, idx;

    lua_newtable(L);

    /* Signature algorithms */
    lua_newtable(L);
    idx = 1;
    for (i = 0; pqc_sig_algs[i] != NULL; i++) {
        if (ssl_pqc_sigalg_accepted(pqc_sig_algs[i])) {
            lua_pushstring(L, pqc_sig_algs[i]);
            lua_rawseti(L, -2, idx++);
        }
    }
    lua_setfield(L, -2, "sigalgs");

    /* KEM groups: pure first, then the hybrids (same order as
     * available_pqc_groups()). */
    lua_newtable(L);
    tables[0] = pqc_kem_groups;
    tables[1] = pqc_hybrid_groups;
    idx = 1;
    for (t = 0; t < 2; t++) {
        for (i = 0; tables[t][i] != NULL; i++) {
            if (ssl_pqc_group_accepted(tables[t][i])) {
                lua_pushstring(L, tables[t][i]);
                lua_rawseti(L, -2, idx++);
            }
        }
    }
    lua_setfield(L, -2, "groups");

    return 1;
}

/* ========================================================================
 * Module registration
 *
 * These functions are registered into the ssl.ctx metatable and the
 * ssl module table from ssl.c via the LOAD_SSL_CUSTOM hook.
 * ======================================================================== */

/**
 * Register PQC TLS functions into the ssl.ctx metatable.
 * Called from luaopen_ssl via LOAD_SSL_CUSTOM macro.
 *
 * @function register_pqc_ssl
 * @local
 */
int
luaopen_ssl_pqc(lua_State *L)
{
    /* Register methods into the existing ssl.ctx class */
    /* Note: These are registered from ssl.c via LOAD_SSL_CUSTOM */

    /* Register module-level functions */
    lua_pushcfunction(L, openssl_ssl_ctx_is_pqc_available);
    lua_setfield(L, -2, "is_pqc_available");

    lua_pushcfunction(L, openssl_ssl_ctx_list_pqc_algorithms);
    lua_setfield(L, -2, "list_pqc_algorithms");

    return 0;
}

/* ========================================================================
 * Functions to be called from ssl.c registration
 *
 * These are the actual function pointers that get added to the
 * ssl_ctx_funcs table in ssl.c via the LOAD_SSL_CUSTOM mechanism.
 * ======================================================================== */

/* Array of functions to add to ssl.ctx methods */
static luaL_Reg pqc_ssl_ctx_methods[] = {
    { "set_pqc_sigalgs",        openssl_ssl_ctx_set_pqc_sigalgs        },
    { "set_pqc_groups",         openssl_ssl_ctx_set_pqc_groups         },
    { "set_pqc_hybrid_groups",  openssl_ssl_ctx_set_pqc_hybrid_groups  },
    { "available_pqc_sigalgs",  openssl_ssl_ctx_available_pqc_sigalgs  },
    { "available_pqc_groups",   openssl_ssl_ctx_available_pqc_groups   },
    /* Old names of the two above.  They were never documented as returning
     * the configured list for longer than one commit, but they were callable,
     * so they keep working and point at the same function. */
    { "get_pqc_sigalgs",        openssl_ssl_ctx_available_pqc_sigalgs  },
    { "get_pqc_groups",         openssl_ssl_ctx_available_pqc_groups   },
    { "is_pqc_available",       openssl_ssl_ctx_is_pqc_available       },
    { NULL,                     NULL                                   },
};
/* Called from ssl.c to register PQC methods into ssl.ctx.
 *
 * We need to get the ssl.ctx metatable and add methods to it.
 * The metatable was created by auxiliar_newclass and its __index
 * table contains all the methods.
 */
void
ssl_pqc_register_ctx_methods(lua_State *L, int ctx_idx)
{
    /* Push the ssl.ctx class metatable.
     * auxiliar_newclass stores metatables in the registry
     * with the class name as key. */
    luaL_getmetatable(L, "openssl.ssl_ctx");
    if (!lua_isnil(L, -1)) {
        /* Get the __index table from the metatable */
        lua_getfield(L, -1, "__index");
        if (lua_istable(L, -1)) {
            /* Add PQC methods to the __index table */
            luaL_setfuncs(L, pqc_ssl_ctx_methods, 0);
        }
        lua_pop(L, 1); /* pop __index table or nil */
    }
    lua_pop(L, 1); /* pop metatable or nil */
}
#endif
