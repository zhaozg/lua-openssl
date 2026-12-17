/***
 * pkey core module
 * Core key management, type mapping, and module registration
 *
 * `pkey` generates, reads, exports and signs with `EVP_PKEY` objects.  A key is
 * an `openssl.evp_pkey` userdata; the class methods (sign, verify, encrypt,
 * decrypt, derive, encapsulate, decapsulate, export, parse, ...) are the same
 * whether the key came from pkey.new(), pkey.read() or `pkey.get_public()`.
 *
 * Post-quantum algorithms are not a separate code path here: ML-DSA (FIPS 204),
 * ML-KEM (FIPS 203), SLH-DSA (FIPS 205) and Falcon are ordinary `EVP_PKEY`
 * types, so pkey.new('ML-DSA-44'), sign/verify, export and read work unchanged
 * wherever the OpenSSL in use can supply them.  The spellings these algorithms
 * answer to, and which build provides which, are listed in `pkey.pqc_names`.
 *
 * @module pkey
 * @see pkey.pqc_names
 * @usage
 *   local openssl = require('openssl')
 *   local pkey = openssl.pkey
 *
 *   local key = pkey.new('rsa', 2048)
 *   local pub = pkey.get_public(key)
 *   assert(pkey.verify(pub, 'hello', pkey.sign(key, 'hello')))
 *
 *   -- post-quantum keys are used through the very same calls
 *   local pq = pkey.new('ML-DSA-44')     -- needs OpenSSL 3.5+ or a provider
 *   local pqpub = pkey.get_public(pq)
 *   assert(pkey.verify(pqpub, 'hello', pkey.sign(pq, 'hello')))
 */
#include "pkey.h"

/* Suppress deprecation warnings for low-level key APIs in OpenSSL 3.0+ */
#ifndef OSSL_NELEM
#define OSSL_NELEM(ary) (sizeof(ary) / sizeof(ary[0]))
#endif

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif

/***
 * Post-quantum algorithm names, and the NID each spelling resolves to.
 *
 * The `pkey` module table carries one integer per known algorithm name, so
 * `openssl.pkey['ML-DSA-44']` is the NID pkey.new() would use (1457 on
 * OpenSSL 3.5).  A name answers under two families of spelling because two
 * naming eras exist:
 *
 *   old OQS provider names   DILITHIUM2   KYBER768   SPHINCS-SHA256   FALCON512
 *   NIST standardized names  ML-DSA-44    ML-KEM-768 SLH-DSA-SHA2-128S  (none)
 *
 * Both families map to the same NID when the NID is the same one -- the entry
 * pair shares it.  Which entries exist at all is decided at compile time, one
 * `#ifdef EVP_PKEY_*` per NID: on a stock OpenSSL 3.5 the NIST names are
 * present and the OQS spellings are not (nothing in the headers defines
 * `EVP_PKEY_DILITHIUM2` there); with the oqsprovider headers in the include
 * path both are.  A name missing from this table can still be accepted by
 * pkey.new(), which asks `OBJ_txt2nid()` first and only then falls back to it,
 * so a name is best probed with pcall(pkey.new, name) rather than looked up
 * here.
 *
 * One line per NID; where both spellings exist they share the NID of the pair:
 *
 *   ML-DSA / DILITHIUM                ML-DSA, any level
 *   ML-DSA-44 / DILITHIUM2            FIPS 204 level 2, signature
 *   ML-DSA-65 / DILITHIUM3            FIPS 204 level 3, signature
 *   ML-DSA-87 / DILITHIUM5            FIPS 204 level 5, signature
 *   ML-KEM / KYBER                    ML-KEM, any level
 *   ML-KEM-512 / KYBER512             FIPS 203 level 1, encapsulation
 *   ML-KEM-768 / KYBER768             FIPS 203 level 3, encapsulation
 *   ML-KEM-1024 / KYBER1024           FIPS 203 level 5, encapsulation
 *   SLH-DSA / SPHINCS                 SLH-DSA, any parameter set
 *   SLH-DSA-SHA2-128S                 FIPS 205, no OQS spelling
 *   SLH-DSA-SHA2-128F                 FIPS 205
 *   SLH-DSA-SHA2-192S                 FIPS 205
 *   SLH-DSA-SHA2-192F                 FIPS 205
 *   SLH-DSA-SHA2-256S                 FIPS 205
 *   SLH-DSA-SHA2-256F                 FIPS 205
 *   SLH-DSA-SHAKE-128S                FIPS 205
 *   SLH-DSA-SHAKE-128F                FIPS 205
 *   SLH-DSA-SHAKE-192S                FIPS 205
 *   SLH-DSA-SHAKE-192F                FIPS 205
 *   SLH-DSA-SHAKE-256S                FIPS 205
 *   SLH-DSA-SHAKE-256F                FIPS 205
 *   SPHINCS-SHA256                    OQS parameter set, no NIST name
 *   SPHINCS-SHAKE256                  OQS parameter set, no NIST name
 *   FALCON                            Falcon, any level, OQS provider only
 *   FALCON512                         OQS provider only, no NIST name
 *   FALCON1024                        OQS provider only, no NIST name
 *
 * @table pkey.pqc_names
 * @usage
 *   local openssl = require('openssl')
 *   print(openssl.pkey['ML-DSA-44'])   --> 1457 on OpenSSL 3.5, nil on 1.1.1
 *   print(openssl.pkey['DILITHIUM2'])  --> nil unless the OQS NID is in the headers
 *
 *   -- the honest availability check is a key generation attempt
 *   local ok, key = pcall(openssl.pkey.new, 'ML-KEM-768')
 *   print(ok and key ~= nil)
 */
/* ========================================================================
 * Type mapping: standard_name2type and helpers
 * ======================================================================== */

static const OSSL_ITEM standard_name2type[] = {
#ifdef EVP_PKEY_RSA
  { EVP_PKEY_RSA,     "RSA"      },
#endif
#ifdef EVP_PKEY_RSA_PSS
  { EVP_PKEY_RSA_PSS, "RSA-PSS"  },
#endif
#ifdef EVP_PKEY_EC
  { EVP_PKEY_EC,      "EC"       },
#endif
#ifdef EVP_PKEY_ED25519
  { EVP_PKEY_ED25519, "ED25519"  },
#endif
#ifdef EVP_PKEY_ED448
  { EVP_PKEY_ED448,   "ED448"    },
#endif
#ifdef EVP_PKEY_X25519
  { EVP_PKEY_X25519,  "X25519"   },
#endif
#ifdef EVP_PKEY_X448
  { EVP_PKEY_X448,    "X448"     },
#endif
#ifdef EVP_PKEY_SM2
  { EVP_PKEY_SM2,     "SM2"      },
#endif
#ifdef EVP_PKEY_DH
  { EVP_PKEY_DH,      "DH"       },
#endif
#ifdef EVP_PKEY_DHX
  { EVP_PKEY_DHX,     "X9.42 DH" },
#endif
#ifdef EVP_PKEY_DHX
  { EVP_PKEY_DHX,     "DHX"      },
#endif
#ifdef EVP_PKEY_DSA
  { EVP_PKEY_DSA,     "DSA"      },
#endif

/* PQC (Post-Quantum Cryptography) algorithm type mappings.
 * These are conditionally compiled based on OpenSSL provider support.
 * When an OQS provider or similar is loaded, these NIDs become available.
 *
 * We support both the old OQS names (DILITHIUM, KYBER, SPHINCS) and the
 * standardized NIST names (ML-DSA, ML-KEM, SLH-DSA) via compatibility
 * macros defined in private.h. */

/* ML-DSA (FIPS 204) - Dilithium */
#ifdef EVP_PKEY_DILITHIUM
  { EVP_PKEY_DILITHIUM, "DILITHIUM"   },
  { EVP_PKEY_DILITHIUM, "ML-DSA"      },
#endif
#ifdef EVP_PKEY_DILITHIUM2
  { EVP_PKEY_DILITHIUM2, "DILITHIUM2"  },
  { EVP_PKEY_DILITHIUM2, "ML-DSA-44"   },
#endif
#ifdef EVP_PKEY_DILITHIUM3
  { EVP_PKEY_DILITHIUM3, "DILITHIUM3"  },
  { EVP_PKEY_DILITHIUM3, "ML-DSA-65"   },
#endif
#ifdef EVP_PKEY_DILITHIUM5
  { EVP_PKEY_DILITHIUM5, "DILITHIUM5"  },
  { EVP_PKEY_DILITHIUM5, "ML-DSA-87"   },
#endif

/* ML-KEM (FIPS 203) - Kyber */
#ifdef EVP_PKEY_KYBER
  { EVP_PKEY_KYBER,     "KYBER"       },
  { EVP_PKEY_KYBER,     "ML-KEM"      },
#endif
#ifdef EVP_PKEY_KYBER512
  { EVP_PKEY_KYBER512,  "KYBER512"    },
  { EVP_PKEY_KYBER512,  "ML-KEM-512"  },
#endif
#ifdef EVP_PKEY_KYBER768
  { EVP_PKEY_KYBER768,  "KYBER768"    },
  { EVP_PKEY_KYBER768,  "ML-KEM-768"  },
#endif
#ifdef EVP_PKEY_KYBER1024
  { EVP_PKEY_KYBER1024, "KYBER1024"   },
  { EVP_PKEY_KYBER1024, "ML-KEM-1024" },
#endif

/* No release defines EVP_PKEY_KYBER* (oqsprovider headers aside), so on a
 * stock build everything above compiles out -- but the NIDs do exist in
 * obj_mac.h on 3.5, 4.0 and Tongsuo, and they are what EVP_PKEY_id() returns
 * for a freshly generated ML-KEM key.  Without these the same key was named by
 * OBJ_nid2sn() as "id-alg-ml-kem-768" while the copy read back from DER said
 * "ML-KEM-768". */
#ifdef NID_ML_KEM_512
  { NID_ML_KEM_512,  "ML-KEM-512"  },
#endif
#ifdef NID_ML_KEM_768
  { NID_ML_KEM_768,  "ML-KEM-768"  },
#endif
#ifdef NID_ML_KEM_1024
  { NID_ML_KEM_1024, "ML-KEM-1024" },
#endif

/* Falcon */
#ifdef EVP_PKEY_FALCON
  { EVP_PKEY_FALCON,    "FALCON"      },
#endif
#ifdef EVP_PKEY_FALCON512
  { EVP_PKEY_FALCON512, "FALCON512"   },
#endif
#ifdef EVP_PKEY_FALCON1024
  { EVP_PKEY_FALCON1024,"FALCON1024"  },
#endif

/* SLH-DSA (FIPS 205) - SPHINCS+ */
#ifdef EVP_PKEY_SPHINCS
  { EVP_PKEY_SPHINCS,   "SPHINCS"     },
  { EVP_PKEY_SPHINCS,   "SLH-DSA"     },
#endif
#ifdef EVP_PKEY_SPHINCSSHA256
  { EVP_PKEY_SPHINCSSHA256, "SPHINCS-SHA256" },
#endif
#ifdef EVP_PKEY_SPHINCSSHAKE256
  { EVP_PKEY_SPHINCSSHAKE256, "SPHINCS-SHAKE256" },
#endif

/* SLH-DSA standardized NIST names (OpenSSL 3.5+) */
#ifdef EVP_PKEY_SLH_DSA_SHA2_128S
  { EVP_PKEY_SLH_DSA_SHA2_128S, "SLH-DSA-SHA2-128S" },
#endif
#ifdef EVP_PKEY_SLH_DSA_SHA2_128F
  { EVP_PKEY_SLH_DSA_SHA2_128F, "SLH-DSA-SHA2-128F" },
#endif
#ifdef EVP_PKEY_SLH_DSA_SHA2_192S
  { EVP_PKEY_SLH_DSA_SHA2_192S, "SLH-DSA-SHA2-192S" },
#endif
#ifdef EVP_PKEY_SLH_DSA_SHA2_192F
  { EVP_PKEY_SLH_DSA_SHA2_192F, "SLH-DSA-SHA2-192F" },
#endif
#ifdef EVP_PKEY_SLH_DSA_SHA2_256S
  { EVP_PKEY_SLH_DSA_SHA2_256S, "SLH-DSA-SHA2-256S" },
#endif
#ifdef EVP_PKEY_SLH_DSA_SHA2_256F
  { EVP_PKEY_SLH_DSA_SHA2_256F, "SLH-DSA-SHA2-256F" },
#endif
#ifdef EVP_PKEY_SLH_DSA_SHAKE_128S
  { EVP_PKEY_SLH_DSA_SHAKE_128S, "SLH-DSA-SHAKE-128S" },
#endif
#ifdef EVP_PKEY_SLH_DSA_SHAKE_128F
  { EVP_PKEY_SLH_DSA_SHAKE_128F, "SLH-DSA-SHAKE-128F" },
#endif
#ifdef EVP_PKEY_SLH_DSA_SHAKE_192S
  { EVP_PKEY_SLH_DSA_SHAKE_192S, "SLH-DSA-SHAKE-192S" },
#endif
#ifdef EVP_PKEY_SLH_DSA_SHAKE_192F
  { EVP_PKEY_SLH_DSA_SHAKE_192F, "SLH-DSA-SHAKE-192F" },
#endif
#ifdef EVP_PKEY_SLH_DSA_SHAKE_256S
  { EVP_PKEY_SLH_DSA_SHAKE_256S, "SLH-DSA-SHAKE-256S" },
#endif
#ifdef EVP_PKEY_SLH_DSA_SHAKE_256F
  { EVP_PKEY_SLH_DSA_SHAKE_256F, "SLH-DSA-SHAKE-256F" },
#endif

/* ML-DSA standardized NIST names (OpenSSL 3.5+ built-in) */
#ifdef EVP_PKEY_ML_DSA_44
  { EVP_PKEY_ML_DSA_44, "ML-DSA-44" },
#endif
#ifdef EVP_PKEY_ML_DSA_65
  { EVP_PKEY_ML_DSA_65, "ML-DSA-65" },
#endif
#ifdef EVP_PKEY_ML_DSA_87
  { EVP_PKEY_ML_DSA_87, "ML-DSA-87" },
#endif

/* ML-KEM standardized NIST names (OpenSSL 3.5+ built-in) */
#ifdef EVP_PKEY_ML_KEM_512
  { EVP_PKEY_ML_KEM_512, "ML-KEM-512" },
#endif
#ifdef EVP_PKEY_ML_KEM_768
  { EVP_PKEY_ML_KEM_768, "ML-KEM-768" },
#endif
#ifdef EVP_PKEY_ML_KEM_1024
  { EVP_PKEY_ML_KEM_1024, "ML-KEM-1024" },
#endif
};

int
luaopenssl_pkey_name2type(const char *name)
{
  size_t i;

  for (i = 0; i < OSSL_NELEM(standard_name2type); i++) {
    if (strcasecmp(name, standard_name2type[i].ptr) == 0) return (int)standard_name2type[i].id;
  }

  return -1;
}

const char *
luaopenssl_pkey_type2name(int type)
{
  size_t      i;
  const char *ret = NULL;

  for (i = 0; i < OSSL_NELEM(standard_name2type); i++) {
    if (type == (int)standard_name2type[i].id) {
      ret = standard_name2type[i].ptr;
      break;
    }
  }

  return ret;
}

/* The type name of a key, spelled the way this module itself spells it.
 *
 * The NID is asked first, exactly as before 3.0 -- an SM2 key made through the
 * EC keymgmt reports "EC" as its keymgmt name on 3.x while EVP_PKEY_id() says
 * NID_sm2, and the module has always called that SM2.
 *
 * When the NID names nothing, 3.x can still answer: a key read back from
 * DER/PEM carries keymgmt data only, EVP_PKEY_id() is -1, and every NID lookup
 * comes back empty -- that is what left parse().type out for PQC keys that
 * had been exported once.  ossl_pkey_type_name() returns the keymgmt name then
 * (NULL below 3.0 and on LibreSSL, which have no keymgmt and no such key).  It
 * is OpenSSL's own spelling -- SLH-DSA-SHA2-128s, with a lowercase parameter
 * letter -- so where that spelling resolves to a NID our table knows, the
 * table's spelling is used instead: info.type then reads the same for a key
 * fresh from pkey.new() and for one read back from DER.
 *
 * OBJ_nid2sn() / OBJ_nid2ln() remain the last resort for a NID nobody listed.
 * NULL when nothing can name the key; the caller then leaves "type" out.
 */
static const char *
pkey_type_name(EVP_PKEY *pkey, int typ)
{
  const char *tname = NULL;

  if (typ > 0) {
    tname = luaopenssl_pkey_type2name(typ);
    if (tname == NULL)
      tname = OBJ_nid2sn(typ);
    if (tname == NULL)
      tname = OBJ_nid2ln(typ);
  }

  if (tname == NULL) {
    tname = ossl_pkey_type_name(pkey);
    if (tname != NULL) {
      int         nid = OBJ_txt2nid(tname);
      const char *alt = nid != NID_undef ? luaopenssl_pkey_type2name(nid) : NULL;
      if (alt != NULL)
        tname = alt;
    }
  }

  return tname;
}

/* ========================================================================
 * PQC signature algorithm NID table
 *
 * This table lists all known PQC signature algorithm NIDs that use
 * internal hashing (no external digest needed). It is used by
 * evp_pkey_needs_null_digest() to detect PQC keys.
 *
 * The table is conditionally compiled: each entry is guarded by
 * #ifdef for the corresponding EVP_PKEY_* macro, so it automatically
 * adapts to the available PQC algorithms in the current OpenSSL build.
 *
 * Both old OQS provider names and standardized NIST names are included.
 * ======================================================================== */

/* Helper macro: add a PQC signature NID to the table if available */
#define PQC_SIG_NID(nid) { nid, #nid }

static const struct {
  int   nid;
  const char *name;
} pqc_sig_nids[] = {
  /* Old OQS provider names */
#ifdef EVP_PKEY_DILITHIUM
  PQC_SIG_NID(EVP_PKEY_DILITHIUM),
#endif
#ifdef EVP_PKEY_DILITHIUM2
  PQC_SIG_NID(EVP_PKEY_DILITHIUM2),
#endif
#ifdef EVP_PKEY_DILITHIUM3
  PQC_SIG_NID(EVP_PKEY_DILITHIUM3),
#endif
#ifdef EVP_PKEY_DILITHIUM5
  PQC_SIG_NID(EVP_PKEY_DILITHIUM5),
#endif
#ifdef EVP_PKEY_FALCON
  PQC_SIG_NID(EVP_PKEY_FALCON),
#endif
#ifdef EVP_PKEY_FALCON512
  PQC_SIG_NID(EVP_PKEY_FALCON512),
#endif
#ifdef EVP_PKEY_FALCON1024
  PQC_SIG_NID(EVP_PKEY_FALCON1024),
#endif
#ifdef EVP_PKEY_SPHINCS
  PQC_SIG_NID(EVP_PKEY_SPHINCS),
#endif
#ifdef EVP_PKEY_SPHINCSSHA256
  PQC_SIG_NID(EVP_PKEY_SPHINCSSHA256),
#endif
#ifdef EVP_PKEY_SPHINCSSHAKE256
  PQC_SIG_NID(EVP_PKEY_SPHINCSSHAKE256),
#endif

  /* Standardized NIST names (OpenSSL 3.5+) */
#ifdef EVP_PKEY_ML_DSA_44
  PQC_SIG_NID(EVP_PKEY_ML_DSA_44),
#endif
#ifdef EVP_PKEY_ML_DSA_65
  PQC_SIG_NID(EVP_PKEY_ML_DSA_65),
#endif
#ifdef EVP_PKEY_ML_DSA_87
  PQC_SIG_NID(EVP_PKEY_ML_DSA_87),
#endif
#ifdef EVP_PKEY_SLH_DSA_SHA2_128S
  PQC_SIG_NID(EVP_PKEY_SLH_DSA_SHA2_128S),
#endif
#ifdef EVP_PKEY_SLH_DSA_SHA2_128F
  PQC_SIG_NID(EVP_PKEY_SLH_DSA_SHA2_128F),
#endif
#ifdef EVP_PKEY_SLH_DSA_SHA2_192S
  PQC_SIG_NID(EVP_PKEY_SLH_DSA_SHA2_192S),
#endif
#ifdef EVP_PKEY_SLH_DSA_SHA2_192F
  PQC_SIG_NID(EVP_PKEY_SLH_DSA_SHA2_192F),
#endif
#ifdef EVP_PKEY_SLH_DSA_SHA2_256S
  PQC_SIG_NID(EVP_PKEY_SLH_DSA_SHA2_256S),
#endif
#ifdef EVP_PKEY_SLH_DSA_SHA2_256F
  PQC_SIG_NID(EVP_PKEY_SLH_DSA_SHA2_256F),
#endif
#ifdef EVP_PKEY_SLH_DSA_SHAKE_128S
  PQC_SIG_NID(EVP_PKEY_SLH_DSA_SHAKE_128S),
#endif
#ifdef EVP_PKEY_SLH_DSA_SHAKE_128F
  PQC_SIG_NID(EVP_PKEY_SLH_DSA_SHAKE_128F),
#endif
#ifdef EVP_PKEY_SLH_DSA_SHAKE_192S
  PQC_SIG_NID(EVP_PKEY_SLH_DSA_SHAKE_192S),
#endif
#ifdef EVP_PKEY_SLH_DSA_SHAKE_192F
  PQC_SIG_NID(EVP_PKEY_SLH_DSA_SHAKE_192F),
#endif
#ifdef EVP_PKEY_SLH_DSA_SHAKE_256S
  PQC_SIG_NID(EVP_PKEY_SLH_DSA_SHAKE_256S),
#endif
#ifdef EVP_PKEY_SLH_DSA_SHAKE_256F
  PQC_SIG_NID(EVP_PKEY_SLH_DSA_SHAKE_256F),
#endif
};

#undef PQC_SIG_NID

/* ========================================================================
 * evp_pkey_is_pqc_sig - Check if a key is a PQC signature algorithm
 *
 * Returns 1 if the key is a PQC signature algorithm (ML-DSA, Falcon,
 * SLH-DSA) that uses internal hashing. Returns 0 otherwise.
 *
 * Uses the pqc_sig_nids[] table for O(1) lookup by NID.
 * For OpenSSL 3.0+, also tries EVP_PKEY_is_a() for keymgmt-based keys
 * where EVP_PKEY_id() may return -1.
 *
 * @tparam evp_pkey pkey the key to check
 * @treturn boolean 1 if PQC signature algorithm, 0 otherwise
 * ======================================================================== */
int
evp_pkey_is_pqc_sig(EVP_PKEY *pkey)
{
  int pkey_id = EVP_PKEY_id(pkey);
  size_t i;

  /* Check against the PQC signature NID table */
  for (i = 0; i < OSSL_NELEM(pqc_sig_nids); i++) {
    if (pkey_id == pqc_sig_nids[i].nid)
      return 1;
  }

  /* For keymgmt-based keys (EVP_PKEY_id == -1), such as PQC public keys
   * obtained via EVP_PKEY_dup on OpenSSL 3.5+, try EVP_PKEY_is_a() */
#if OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined(LIBRESSL_VERSION_NUMBER)
  if (pkey_id == -1) {
    /* Check against known PQC signature algorithm names */
    for (i = 0; i < OSSL_NELEM(pqc_sig_nids); i++) {
      if (EVP_PKEY_is_a(pkey, pqc_sig_nids[i].name)) {
        return 1;
      }
    }
  }
#else
  (void)pkey_id;
  /* On older OpenSSL, keymgmt-based keys don't exist, so nothing to do */
#endif

  return 0;
}

/* ========================================================================
 * evp_pkey_needs_null_digest - Check if a key uses internal hashing
 *
 * Check if a key type uses internal hashing and does not need an external
 * digest algorithm. This applies to:
 *   - EdDSA (Ed25519, Ed448)
 *   - PQC signature algorithms: ML-DSA (Dilithium), Falcon, SLH-DSA (SPHINCS+)
 *   - Keymgmt-based keys (EVP_PKEY_id == -1) as fallback
 *
 * @tparam evp_pkey pkey the key to check
 * @treturn boolean true if the key uses internal hashing
 * ======================================================================== */
int
evp_pkey_needs_null_digest(EVP_PKEY *pkey)
{
  int pkey_type = EVP_PKEY_type(EVP_PKEY_id(pkey));

  /* EdDSA keys (Ed25519, Ed448) use internal hashing */
#ifdef EVP_PKEY_ED25519
  if (pkey_type == EVP_PKEY_ED25519
#ifdef EVP_PKEY_ED448
      || pkey_type == EVP_PKEY_ED448
#endif
  ) {
    return 1;
  }
#endif

  /* PQC signature algorithms use internal hashing */
  if (evp_pkey_is_pqc_sig(pkey))
    return 1;

  /* Fallback: for keymgmt-based keys (EVP_PKEY_id == -1), such as
   * PQC public keys obtained via EVP_PKEY_dup, try NULL digest.
   * These algorithms (ML-DSA, SLH-DSA) use internal hashing. */
  if (EVP_PKEY_id(pkey) == -1)
    return 1;

  return 0;
}

/* ========================================================================
 * openssl_pkey_free - __gc metamethod
 * ======================================================================== */

/***
 * free EVP_PKEY object
 * @function __gc
 * @treturn nil always returns nil
 */
int
openssl_pkey_free(lua_State *L)
{
  EVP_PKEY *pkey = CHECK_OBJECT(1, EVP_PKEY, "openssl.evp_pkey");
  EVP_PKEY_free(pkey);
  return 0;
}

/* ========================================================================
 * openssl_pkey_bits
 * ======================================================================== */

/***
 * get key bits
 * @function bits
 * @treturn integer key size in bits
 *
 * For the keymgmt-only algorithms (ML-DSA, ML-KEM, SLH-DSA) this is
 * `EVP_PKEY_bits()` as it comes, i.e. the size of the key material
 * (ML-DSA-44 -> 10496), not a security level; `parse()`'s `security_bits` is the
 * field that answers the latter (128 for ML-DSA-44).
 */
int
openssl_pkey_bits(lua_State *L)
{
  EVP_PKEY   *pkey = CHECK_OBJECT(1, EVP_PKEY, "openssl.evp_pkey");
  lua_Integer ret = EVP_PKEY_bits(pkey);
  lua_pushinteger(L, ret);
  return 1;
}

/* ========================================================================
 * openssl_pkey_missing_parameters
 * ======================================================================== */

/***
 * check if key parameters are missing
 * @function missing_parameters
 * @treturn boolean true if key is missing parameters
 *
 * The old name `missing_paramaters` is kept as a legacy alias.
 */
int
openssl_pkey_missing_parameters(lua_State *L)
{
  EVP_PKEY *pkey = CHECK_OBJECT(1, EVP_PKEY, "openssl.evp_pkey");
  int       ret = EVP_PKEY_missing_parameters(pkey);
  lua_pushboolean(L, ret == 1);
  return 1;
}

/* ========================================================================
 * openssl_pkey_is_private1
 * ======================================================================== */

/***
 * return key is private or not
 * @function is_private
 * @treturn boolean true is private or public key
 *
 * What answers the question depends on what the OpenSSL build offers.  On
 * 3.0+ the key types without a legacy accessor (ML-DSA, ML-KEM, SLH-DSA,
 * Falcon, and any other keymgmt-only type) go through
 * `EVP_PKEY_private_check()`; below 3.0 the EdDSA/XEC types, which keep their
 * private part as raw bytes, are asked with `EVP_PKEY_get_raw_private_key()`.
 * export() relies on this to pick the private encoding, so a private
 * Ed25519 key answers true on 1.1.x too instead of exporting its public
 * half.
 */
int
openssl_pkey_is_private1(lua_State *L)
{
  EVP_PKEY *pkey = CHECK_OBJECT(1, EVP_PKEY, "openssl.evp_pkey");
  int private = openssl_pkey_is_private(pkey);
  luaL_argcheck(L, private == 0 || private == 1, 1, "not support");

  lua_pushboolean(L, private);
  return 1;
}

/* ========================================================================
 * openssl_pkey_get_public
 * ======================================================================== */

/***
 * return public key
 * @function get_public
 * @tparam openssl.evp_pkey pkey private key (or key with public key data)
 * @treturn openssl.evp_pkey pub public key
 * @treturn[2] nil
 * @treturn[2] string error message
 *
 * For traditional algorithms (RSA, EC, Ed25519, etc.), uses standard
 * i2d_PUBKEY/d2i_PUBKEY round-trip.
 *
 * For PQC algorithms (ML-DSA, ML-KEM, SLH-DSA, etc.) where the
 * SubjectPublicKeyInfo round-trip may fail, falls back to EVP_PKEY_dup().
 * PQC private keys contain the full public key data internally.
 *
 * @see openssl/evp.h:EVP_PKEY_dup
 * @usage
 * local key = pkey.new("ML-DSA-44")
 * local pub = pkey.get_public(key)
 * assert(not pub:is_private())
 */
int
openssl_pkey_get_public(lua_State *L)
{
  EVP_PKEY *pkey = CHECK_OBJECT(1, EVP_PKEY, "openssl.evp_pkey");
  int       ret = 0;
  size_t    len;

#if OPENSSL_VERSION_NUMBER > 0x30100000L && !defined(LIBRESSL_VERSION_NUMBER)
  if (EVP_PKEY_id(pkey) == EVP_PKEY_SM2) {
    /* NOTES: bugs in openssl3 for SM2, ugly hack */
    EC_KEY *ec = (EC_KEY*)EVP_PKEY_get0_EC_KEY(pkey);
    ec = EC_KEY_dup(ec);
    EC_KEY_set_private_key(ec, NULL);
    pkey = EVP_PKEY_new();
    EVP_PKEY_assign_EC_KEY(pkey, ec);
    PUSH_OBJECT(pkey, "openssl.evp_pkey");
    return 1;
  }
#endif

  /* Try standard i2d_PUBKEY/d2i_PUBKEY round-trip first.
   * This works for traditional algorithms (RSA, EC, Ed25519, etc.) */
  len = i2d_PUBKEY(pkey, NULL);

  if (len > 0) {
    unsigned char *buf = OPENSSL_malloc(len);

    if (buf != NULL) {
      unsigned char *p = buf;
      EVP_PKEY      *pub = EVP_PKEY_new();
#if OPENSSL_VERSION_NUMBER > 0x30000000L && !defined(LIBRESSL_VERSION_NUMBER)
      EVP_PKEY_copy_parameters(pub, pkey);
#endif
      len = i2d_PUBKEY(pkey, &p);
      p = buf;
      pub = d2i_PUBKEY(&pub, (const unsigned char **)&p, len);
      if (pub) {
        /* Check if the reconstructed key has a valid type.
         * For PQC keys on OpenSSL 3.5+, d2i_PUBKEY may return id=-1
         * (EVP_PKEY_KEYMGMT). In that case, fall through to the dup path. */
        int pub_id = EVP_PKEY_id(pub);
        if (pub_id != NID_undef) {
          PUSH_OBJECT(pub, "openssl.evp_pkey");
          ret = 1;
        } else {
          EVP_PKEY_free(pub);
        }
      }
      OPENSSL_free(buf);
    }
  }

  /* Fallback: for PQC keys (ML-DSA, ML-KEM, SLH-DSA, etc.) where
   * the SubjectPublicKeyInfo round-trip returns id=-1, use EVP_PKEY_dup.
   * PQC signature algorithm private keys contain the full public key data,
   * so a dup'd key can be used for verification. */
  if (!ret) {
    EVP_PKEY *pub = EVP_PKEY_dup(pkey);
    if (pub) {
      PUSH_OBJECT(pub, "openssl.evp_pkey");
      ret = 1;
    }
  }

  return ret;
}

/* ========================================================================
 * openssl_pkey_parse
 * ======================================================================== */

/***
 * get key details as table
 * @function parse
 * @treturn table infos with key bits, size, type, and algorithm-specific fields.
 *  For traditional algorithms (RSA, DSA, DH, EC), includes the raw key object
 *  (rsa, dsa, dh, ec) with factor hex encoded bignums; SM2 adds sm2.
 *  For PQC algorithms (ML-DSA, ML-KEM, SLH-DSA, etc.) the fields come from
 *  the OpenSSL 3.x PARAM API and are present only when the key answers for
 *  them:
 *    - `type`: algorithm name, e.g. "ML-DSA-44"
 *    - `algorithm`: `OSSL_PKEY_PARAM_ALGORITHM_ID`, when the provider offers it
 *    - `pub_key_raw`: raw public key bytes, `OSSL_PKEY_PARAM_PUB_KEY`
 *    - `security_bits`: security strength in bits, `OSSL_PKEY_PARAM_SECURITY_BITS`
 *  A freshly generated ML-DSA-44 key reports bits 10496, size 2420 (the
 *  signature size), `security_bits` 128 and a `pub_key_raw` of the public key.
 *
 *  `type` is the name the `pkey` module itself uses -- the one pkey.new() takes
 *  and pkey.pqc_names lists -- and it reads the same for a key from pkey.new()
 *  and for one read back from DER/PEM.  A key read back is keymgmt data with
 *  `EVP_PKEY_id()` == -1, so the name there comes from the keymgmt itself, not
 *  from a NID (see pkey_type_name()).
 * @usage
 * local info = key:parse()
 * print(info.type, info.bits, info.size)
 * -- For PQC keys:
 * -- print(info.type, info.security_bits, #info.pub_key_raw)
 */
int
openssl_pkey_parse(lua_State *L)
{
  EVP_PKEY *pkey = CHECK_OBJECT(1, EVP_PKEY, "openssl.evp_pkey");
  int       typ = EVP_PKEY_id(pkey);
  int       have_type;

  lua_newtable(L);

  AUXILIAR_SET(L, -1, "bits", EVP_PKEY_bits(pkey), integer);
  AUXILIAR_SET(L, -1, "size", EVP_PKEY_size(pkey), integer);

  /* Type name; see pkey_type_name() for where it comes from.  Reading it
   * through the keymgmt name is what makes a key read back from DER/PEM name
   * itself: EVP_PKEY_id() is -1 there and the NID tables know nothing. */
  {
    const char *tname = pkey_type_name(pkey, typ);
    if (tname != NULL)
      AUXILIAR_SET(L, -1, "type", tname, string);
    have_type = (tname != NULL);
  }

  switch (typ) {
#ifndef OPENSSL_NO_RSA
  case EVP_PKEY_RSA: {
    RSA *rsa = EVP_PKEY_get1_RSA(pkey);
    PUSH_OBJECT(rsa, "openssl.rsa");
    lua_setfield(L, -2, "rsa");
  } break;
#endif
#ifndef OPENSSL_NO_DSA
  case EVP_PKEY_DSA: {
    DSA *dsa = EVP_PKEY_get1_DSA(pkey);
    PUSH_OBJECT(dsa, "openssl.dsa");
    lua_setfield(L, -2, "dsa");
  } break;
#endif
#ifndef OPENSSL_NO_DH
  case EVP_PKEY_DH: {
    DH *dh = EVP_PKEY_get1_DH(pkey);
    PUSH_OBJECT(dh, "openssl.dh");
    lua_setfield(L, -2, "dh");
  } break;
#endif
#if OPENSSL_VERSION_NUMBER > 0x30000000
#ifndef OPENSSL_NO_SM2
  case EVP_PKEY_SM2: {
    const EC_KEY *ec = EVP_PKEY_get1_EC_KEY(pkey);
    PUSH_OBJECT(ec, "openssl.ec_key");
    lua_setfield(L, -2, "sm2");
  } break;
#endif
#endif
#ifndef OPENSSL_NO_EC
  case EVP_PKEY_EC:
#if OPENSSL_VERSION_NUMBER < 0x30000000
#ifdef EVP_PKEY_SM2
  case EVP_PKEY_SM2:
#endif
#endif
  {
    const EC_KEY *ec = EVP_PKEY_get1_EC_KEY(pkey);
    PUSH_OBJECT(ec, "openssl.ec_key");
    lua_setfield(L, -2, "ec");
  } break;
#endif

  default:
  {
    /* For unknown key types (including PQC algorithms), try to extract
     * generic parameters via OpenSSL 3.x PARAM API */
#if defined(OSSL_PKEY_PARAM_ALGORITHM_ID)
    {
      /* Try to get the algorithm ID (works for PQC keys with OQS provider) */
      char alg_name[256];
      size_t alg_len = sizeof(alg_name);
      if (EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_ALGORITHM_ID,
                                          alg_name, sizeof(alg_name), &alg_len)) {
        AUXILIAR_SET(L, -1, "algorithm", alg_name, string);
        /* Only a last resort for "type": it is already the keymgmt name on
         * 3.x, and the provider's algorithm-id string is not the spelling
         * pkey.new() answers to. */
        if (!have_type) {
          AUXILIAR_SET(L, -1, "type", alg_name, string);
          have_type = 1;
        }
      }

      /* Try to get public key raw bytes for display */
      unsigned char *pubkey_buf = NULL;
      size_t pubkey_len = 0;
      if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                           NULL, 0, &pubkey_len) && pubkey_len > 0) {
        pubkey_buf = OPENSSL_malloc(pubkey_len);
        if (pubkey_buf) {
          if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                               pubkey_buf, pubkey_len, &pubkey_len)) {
            lua_pushlstring(L, (const char *)pubkey_buf, pubkey_len);
            lua_setfield(L, -2, "pub_key_raw");
          }
          OPENSSL_free(pubkey_buf);
        }
      }

      /* Try to get security bits for PQC keys */
      {
        int sec_bits = 0;
        if (EVP_PKEY_get_int_param(pkey, OSSL_PKEY_PARAM_SECURITY_BITS, &sec_bits)) {
          AUXILIAR_SET(L, -1, "security_bits", sec_bits, integer);
        }
      }
    }
#else
    {
      /* On older OpenSSL, just record the type name if we can */
      const char *tname = luaopenssl_pkey_type2name(typ);
      if (tname) {
        AUXILIAR_SET(L, -1, "key_type_name", tname, string);
        /* Also update the "type" field */
        AUXILIAR_SET(L, -1, "type", tname, string);
      }
    }
#endif
    break;
  }
  }
  return 1;
}

/* ========================================================================
 * openssl_pkey_export
 * ======================================================================== */

/***
 * openssl.evp_pkey object
 * @type evp_pkey
 */

/***
export evp_pkey as pem/der string
@function export
@tparam[opt='pem'] string fmt export as 'pem' or 'der' format, default is 'pem'
@tparam[opt=false] boolean raw true for export low layer key just rsa,dsa,ec
@tparam[opt] string passphrase if given, export key will encrypt with aes-128-cbc,
only need when export private key
@treturn string key in the requested encoding

A key whose algorithm has no low-level export (ML-DSA, ML-KEM, SLH-DSA, Falcon,
and anything else keymgmt-only) is written as PKCS#8 PrivateKeyInfo for a
private key and SubjectPublicKeyInfo for a public one; `raw` is ignored for
them.  pkey.read() reads such a key back with the generic path, so an
export/read round trip keeps sign and verify working.
@see pkey.pqc_names
*/
int openssl_pkey_export(lua_State *L)
{
  EVP_PKEY         *key;
  int               ispriv = 0;
  int               exraw = 0;
  int               fmt = FORMAT_AUTO;
  size_t            passphrase_len = 0;
  BIO              *bio_out = NULL;
  int               ret = 0;
  const EVP_CIPHER *cipher;
  const char       *passphrase = NULL;

  key = CHECK_OBJECT(1, EVP_PKEY, "openssl.evp_pkey");
  ispriv = openssl_pkey_is_private(key);

  fmt = lua_type(L, 2);
  luaL_argcheck(L, fmt == LUA_TSTRING || fmt == LUA_TNONE, 2, "only accept 'pem','der' or none");
  fmt = luaL_checkoption(L, 2, "pem", format);
  luaL_argcheck(
    L, fmt == FORMAT_PEM || fmt == FORMAT_DER, 2, "only accept pem or der, default is pem");

  if (!lua_isnone(L, 3)) exraw = lua_toboolean(L, 3);
  passphrase = luaL_optlstring(L, 4, NULL, &passphrase_len);

  if (passphrase) {
    cipher = (EVP_CIPHER *)EVP_aes_128_cbc();
  } else {
    cipher = NULL;
  }

  bio_out = BIO_new(BIO_s_mem());
  if (fmt == FORMAT_PEM) {
    if (exraw == 0) {
      ret = ispriv
              ? PEM_write_bio_PrivateKey(
                  bio_out, key, cipher, (unsigned char *)passphrase, passphrase_len, NULL, NULL)
              : PEM_write_bio_PUBKEY(bio_out, key);
    } else {
      /* export raw key format */
      switch (EVP_PKEY_type(EVP_PKEY_id(key))) {
#ifndef OPENSSL_NO_RSA
      case EVP_PKEY_RSA:
        ret = ispriv ? PEM_write_bio_RSAPrivateKey(bio_out,
                                                   EVP_PKEY_get0_RSA(key),
                                                   cipher,
                                                   (unsigned char *)passphrase,
                                                   passphrase_len,
                                                   NULL,
                                                   NULL)
                     : PEM_write_bio_RSAPublicKey(bio_out, EVP_PKEY_get0_RSA(key));
        break;
#endif
#ifndef OPENSSL_NO_DSA
      case EVP_PKEY_DSA: {
        ret = ispriv ? PEM_write_bio_DSAPrivateKey(bio_out,
                                                   EVP_PKEY_get0_DSA(key),
                                                   cipher,
                                                   (unsigned char *)passphrase,
                                                   passphrase_len,
                                                   NULL,
                                                   NULL)
                     : PEM_write_bio_DSA_PUBKEY(bio_out, EVP_PKEY_get0_DSA(key));
      } break;
#endif
#ifndef OPENSSL_NO_EC
      case EVP_PKEY_EC:
        ret = ispriv ? PEM_write_bio_ECPrivateKey(bio_out,
                                                  EVP_PKEY_get0_EC_KEY(key),
                                                  cipher,
                                                  (unsigned char *)passphrase,
                                                  passphrase_len,
                                                  NULL,
                                                  NULL)
                     : PEM_write_bio_EC_PUBKEY(bio_out, EVP_PKEY_get0_EC_KEY(key));
        break;
#endif
      default:
        break;
      }
    }
  } else {
    /* out put der */
    if (exraw == 0) {
      ret = ispriv ? (passphrase == NULL
                        ? i2d_PrivateKey_bio(bio_out, key)
                        : i2d_PKCS8PrivateKey_bio(
                            bio_out, key, cipher, (char *)passphrase, passphrase_len, NULL, NULL))
                   : i2d_PUBKEY_bio(bio_out, key);
    } else {
      /* output raw key, rsa, ec, dh, dsa */
      switch (EVP_PKEY_type(EVP_PKEY_id(key))) {
#ifndef OPENSSL_NO_RSA
      case EVP_PKEY_RSA:
        ret = ispriv ? i2d_RSAPrivateKey_bio(bio_out, EVP_PKEY_get0_RSA(key))
                     : i2d_RSAPublicKey_bio(bio_out, EVP_PKEY_get0_RSA(key));
        break;
#endif
#ifndef OPENSSL_NO_DSA
      case EVP_PKEY_DSA: {
        ret = ispriv ? i2d_DSAPrivateKey_bio(bio_out, EVP_PKEY_get0_DSA(key))
                     : i2d_DSA_PUBKEY_bio(bio_out, EVP_PKEY_get0_DSA(key));
      } break;
#endif
#ifndef OPENSSL_NO_EC
      case EVP_PKEY_EC:
        ret = ispriv ? i2d_ECPrivateKey_bio(bio_out, EVP_PKEY_get0_EC_KEY(key))
                     : i2d_EC_PUBKEY_bio(bio_out, EVP_PKEY_get0_EC_KEY(key));
        break;
#endif
      default:
        ret = ispriv ? i2d_PrivateKey_bio(bio_out, key) : i2d_PUBKEY_bio(bio_out, key);
      }
    }
  }

  if (ret) {
    char *bio_mem_ptr;
    long  bio_mem_len;

    bio_mem_len = BIO_get_mem_data(bio_out, &bio_mem_ptr);

    lua_pushlstring(L, bio_mem_ptr, bio_mem_len);
    ret = 1;
  }

  if (bio_out) BIO_free(bio_out);

  return ret;
}

/* ========================================================================
 * openssl_pkey_encrypt / decrypt (RSA only)
 * ======================================================================== */

/***
 * encrypt message with public key
 * encrypt length of message must not longer than key size, if shorter will do padding,currently
 * supports 6 padding modes. They are: pkcs1, sslv23, no, oaep, x931, pss.
 * @function encrypt
 * @tparam string data data to be encrypted
 * @tparam string[opt='pkcs1'] string padding padding mode
 * @treturn string encrypted message
 */
int
openssl_pkey_encrypt(lua_State *L)
{
  size_t        dlen = 0;
  EVP_PKEY     *pkey = CHECK_OBJECT(1, EVP_PKEY, "openssl.evp_pkey");
  const char   *data = luaL_checklstring(L, 2, &dlen);
  int           padding = openssl_get_padding(L, 3, "pkcs1");
  ENGINE       *engine = lua_isnoneornil(L, 4) ? NULL : CHECK_OBJECT(4, ENGINE, "openssl.engine");
  size_t        clen = EVP_PKEY_size(pkey);
  EVP_PKEY_CTX *ctx = NULL;
  int           ret = 0;
  int           typ = EVP_PKEY_type(EVP_PKEY_id(pkey));

  luaL_argcheck(
    L, typ == EVP_PKEY_RSA || typ == EVP_PKEY_RSA2, 1, "EVP_PKEY must be of type RSA or RSA2");

  ctx = EVP_PKEY_CTX_new(pkey, engine);
  if (EVP_PKEY_encrypt_init(ctx) == 1) {
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, padding) == 1) {
      byte *buf = malloc(clen);
      if (EVP_PKEY_encrypt(ctx, buf, &clen, (const unsigned char *)data, dlen) == 1) {
        lua_pushlstring(L, (const char *)buf, clen);
        ret = 1;
      }
      free(buf);
    }
  }
  EVP_PKEY_CTX_free(ctx);

  return ret;
}

/***
 * decrypt message with private key
 * pair with encrypt
 * @function decrypt
 * @tparam string data data to be decrypted
 * @tparam string[opt='pkcs1'] string padding padding mode
 * @treturn[1] string result
 * @treturn[2] nil
 */
int
openssl_pkey_decrypt(lua_State *L)
{
  size_t        dlen = 0;
  EVP_PKEY     *pkey = CHECK_OBJECT(1, EVP_PKEY, "openssl.evp_pkey");
  const char   *data = luaL_checklstring(L, 2, &dlen);
  int           padding = openssl_get_padding(L, 3, "pkcs1");
  ENGINE       *engine = lua_isnoneornil(L, 4) ? NULL : CHECK_OBJECT(4, ENGINE, "openssl.engine");
  size_t        clen = EVP_PKEY_size(pkey);
  EVP_PKEY_CTX *ctx = NULL;
  int           ret = 0;
  int           type = EVP_PKEY_type(EVP_PKEY_id(pkey));

  luaL_argcheck(
    L, type == EVP_PKEY_RSA || type == EVP_PKEY_RSA2, 1, "EVP_PKEY must be of type RSA or RSA2");

  ctx = EVP_PKEY_CTX_new(pkey, engine);
  if (EVP_PKEY_decrypt_init(ctx) == 1) {
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, padding) == 1) {
      byte *buf = malloc(clen);

      if (EVP_PKEY_decrypt(ctx, buf, &clen, (const unsigned char *)data, dlen) == 1) {
        lua_pushlstring(L, (const char *)buf, clen);
        ret = 1;
      }
      free(buf);
    }
  }
  EVP_PKEY_CTX_free(ctx);

  return ret;
}

/* ========================================================================
 * openssl_pkey_ctx - create EVP_PKEY_CTX context
 * ======================================================================== */

/***
 * create EVP_PKEY_CTX context for public key operations
 * @function ctx
 * @tparam[opt] openssl.engine engine optional engine for hardware acceleration
 * @treturn evp_pkey_ctx public key context object for RSA operations
 */
int
openssl_pkey_ctx(lua_State *L)
{
  EVP_PKEY     *pkey = CHECK_OBJECT(1, EVP_PKEY, "openssl.evp_pkey");
  ENGINE       *engine = lua_isnoneornil(L, 2) ? NULL : CHECK_OBJECT(2, ENGINE, "openssl.engine");
  EVP_PKEY_CTX *ctx = NULL;
  int           typ = EVP_PKEY_type(EVP_PKEY_id(pkey));

  luaL_argcheck(
    L, typ == EVP_PKEY_RSA || typ == EVP_PKEY_RSA2, 1, "EVP_PKEY must be of type RSA or RSA2");

  ctx = EVP_PKEY_CTX_new(pkey, engine);
  if (ctx) {
    PUSH_OBJECT(ctx, "openssl.evp_pkey_ctx");
    return 1;
  }

  return openssl_pushresult(L, 0);
}

/* ========================================================================
 * EVP_PKEY_CTX operations
 * ======================================================================== */

/***
 * create new EVP_PKEY_CTX context
 * @function ctx_new
 * @tparam string|integer alg algorithm name or NID; a name is resolved with
 *  `OBJ_txt2nid()` only, so it must be one the OpenSSL in use knows, e.g.
 *  'RSA', 'EC', or 'ML-DSA-44' on 3.5+; see `pkey.pqc_names`
 * @tparam[opt] openssl.engine engine optional engine for hardware acceleration
 * @treturn evp_pkey_ctx public key context object
 * @treturn[2] nil
 * @treturn[2] string error message
 * @usage
 * local ctx = pkey.ctx_new('ML-KEM-768')   -- ctx:keygen() then yields a ML-KEM key
 * local ctx2 = pkey.ctx_new('ED25519')
 */
int
openssl_pkey_ctx_new(lua_State *L)
{
  int     nid = lua_isnumber(L, 1) ? lua_tointeger(L, 1) : OBJ_txt2nid(luaL_checkstring(L, 1));
  ENGINE *eng = lua_isnoneornil(L, 2) ? NULL : CHECK_OBJECT(2, ENGINE, "openssl.engine");
  EVP_PKEY_CTX *pctx;

  luaL_argcheck(L, nid > 0, 1, "invalid public key algorithm");

  pctx = EVP_PKEY_CTX_new_id(nid, eng);
  if (pctx) {
    PUSH_OBJECT(pctx, "openssl.evp_pkey_ctx");
    return 1;
  }
  return openssl_pushresult(L, 0);
}

/***
 * free EVP_PKEY_CTX context
 * @function __gc
 * @treturn nil always returns nil
 */
int
openssl_pkey_ctx_free(lua_State *L)
{
  EVP_PKEY_CTX *ctx = CHECK_OBJECT(1, EVP_PKEY_CTX, "openssl.evp_pkey_ctx");
  EVP_PKEY_CTX_free(ctx);
  return 0;
}

/***
 * generate key
 * @function keygen
 * @treturn openssl.evp_pkey generated key
 */
int
openssl_pkey_ctx_keygen(lua_State *L)
{
  EVP_PKEY_CTX *ctx = CHECK_OBJECT(1, EVP_PKEY_CTX, "openssl.evp_pkey_ctx");
  int           bits = luaL_optinteger(L, 2, 0);
  EVP_PKEY     *pkey = NULL;

  int ret = EVP_PKEY_keygen_init(ctx);
  if (ret == 1) {
    ret = EVP_PKEY_keygen(ctx, &pkey);
  }
  if (ret == 1) {
    PUSH_OBJECT(pkey, "openssl.evp_pkey");
  } else if (ret == -2) {
    lua_pushnil(L);
    lua_pushstring(L, "NOT_SUPPORT");
    ret = 2;
  } else
    ret = openssl_pushresult(L, ret);

  (void)bits;
  return ret;
}

/***
 * ctrl
 * @function ctrl
 * @tparam integer|string type ctrl type number, or a ctrl name string
 * @tparam integer|string value ctrl p1 value when type is a number, or the
 *  value string handed to `EVP_PKEY_CTX_ctrl_str()` when type is a string
 * @tparam[opt=0] integer p2 ctrl p2 value, only for the numeric form
 * @treturn boolean true when OpenSSL accepted the control
 */
int
openssl_pkey_ctx_ctrl(lua_State *L)
{
  EVP_PKEY_CTX *ctx = CHECK_OBJECT(1, EVP_PKEY_CTX, "openssl.evp_pkey_ctx");
  int           ret = 0;

  if (lua_isnumber(L, 2)) {
    int type = lua_tointeger(L, 2);
    int p1 = luaL_checkint(L, 3);
    long p2 = luaL_optlong(L, 4, 0);
    ret = EVP_PKEY_CTX_ctrl(ctx, -1, type, p1, p2, NULL);
  } else if (lua_isstring(L, 2)) {
    const char *name = lua_tostring(L, 2);
    const char *value = luaL_checkstring(L, 3);
    ret = EVP_PKEY_CTX_ctrl_str(ctx, name, value);
  }

  lua_pushboolean(L, ret > 0);
  return 1;
}

/***
 * decrypt_init
 * @function decrypt_init
 * @tparam[opt] string|env_digest md_alg digest algorithm
 * @treturn boolean true for success
 */
int
openssl_pkey_ctx_decrypt_init(lua_State *L)
{
  EVP_PKEY_CTX *ctx = CHECK_OBJECT(1, EVP_PKEY_CTX, "openssl.evp_pkey_ctx");

  if (EVP_PKEY_decrypt_init(ctx) <= 0) return openssl_pushresult(L, 0);

  lua_pushvalue(L, 1);
  return 1;
}

/***
 * encrypt_init
 * @function encrypt_init
 * @tparam[opt] string|env_digest md_alg digest algorithm
 * @treturn boolean true for success
 */
int
openssl_pkey_ctx_encrypt_init(lua_State *L)
{
  EVP_PKEY_CTX *ctx = CHECK_OBJECT(1, EVP_PKEY_CTX, "openssl.evp_pkey_ctx");

  if (EVP_PKEY_encrypt_init(ctx) <= 0) return openssl_pushresult(L, 0);

  lua_pushvalue(L, 1);
  return 1;
}

/***
 * verify_init
 * @function verify_init
 * @tparam[opt] string|env_digest md_alg digest algorithm
 * @treturn boolean true for success
 */
int
openssl_pkey_ctx_verify_init(lua_State *L)
{
  EVP_PKEY_CTX *ctx = CHECK_OBJECT(1, EVP_PKEY_CTX, "openssl.evp_pkey_ctx");

  if (EVP_PKEY_verify_init(ctx) <= 0) return openssl_pushresult(L, 0);

  lua_pushvalue(L, 1);
  return 1;
}

/***
 * sign_init
 * @function sign_init
 * @tparam[opt] string|env_digest md_alg digest algorithm
 * @treturn boolean true for success
 */
int
openssl_pkey_ctx_sign_init(lua_State *L)
{
  EVP_PKEY_CTX *ctx = CHECK_OBJECT(1, EVP_PKEY_CTX, "openssl.evp_pkey_ctx");

  if (EVP_PKEY_sign_init(ctx) <= 0) return openssl_pushresult(L, 0);

  lua_pushvalue(L, 1);
  return 1;
}

/***
 * decrypt
 * @function decrypt
 * @tparam string data data to decrypt
 * @treturn string decrypted data
 */
int
openssl_pkey_ctx_decrypt(lua_State *L)
{
  EVP_PKEY_CTX *ctx = CHECK_OBJECT(1, EVP_PKEY_CTX, "openssl.evp_pkey_ctx");
  size_t        dlen = 0;
  const char   *data = luaL_checklstring(L, 2, &dlen);
  int           ret = 0;

  size_t clen = dlen;
  byte  *buf = malloc(clen);
  if (EVP_PKEY_decrypt(ctx, buf, &clen, (const unsigned char *)data, dlen) == 1) {
    lua_pushlstring(L, (const char *)buf, clen);
    ret = 1;
  }
  free(buf);

  return ret;
}

/***
 * encrypt
 * @function encrypt
 * @tparam string data data to encrypt
 * @treturn string encrypted data
 */
int
openssl_pkey_ctx_encrypt(lua_State *L)
{
  EVP_PKEY_CTX *ctx = CHECK_OBJECT(1, EVP_PKEY_CTX, "openssl.evp_pkey_ctx");
  size_t        in_len = 0;
  const char   *in = luaL_checklstring(L, 2, &in_len);
  int           ret = 0;
  size_t        buf_len = 0;
  byte         *buf = NULL;

  if (EVP_PKEY_encrypt(ctx, NULL, &buf_len, (const unsigned char *)in, in_len) > 0) {
    buf = malloc(buf_len);
    if (EVP_PKEY_encrypt(ctx, buf, &buf_len, (const unsigned char *)in, in_len) > 0) {
      lua_pushlstring(L, (const char *)buf, buf_len);
      ret = 1;
    }
    free(buf);
  }

  return ret;
}

/***
 * verify
 * @function verify
 * @tparam string sig signature
 * @tparam string data data to verify
 * @treturn boolean true if signature is valid
 */
int
openssl_pkey_ctx_verify(lua_State *L)
{
  EVP_PKEY_CTX *pCtx = CHECK_OBJECT(1, EVP_PKEY_CTX, "openssl.evp_pkey_ctx");
  size_t        dlen = 0;
  const char   *data = luaL_checklstring(L, 2, &dlen);
  size_t        slen = 0;
  const char   *sign = luaL_checklstring(L, 3, &slen);

  int ret
    = EVP_PKEY_verify(pCtx, (const unsigned char *)data, dlen, (const unsigned char *)sign, slen);
  lua_pushboolean(L, ret > 0);

  return 1;
}

/***
 * sign
 * @function sign
 * @tparam string data data to sign
 * @treturn string signature
 */
int
openssl_pkey_ctx_sign(lua_State *L)
{
  EVP_PKEY_CTX  *pCtx = CHECK_OBJECT(1, EVP_PKEY_CTX, "openssl.evp_pkey_ctx");
  size_t         digest_len = 0;
  const char    *digest = luaL_checklstring(L, 2, &digest_len);
  size_t         sig_len = 0;
  unsigned char *sig = NULL;
  int            ret = 0;

  if (EVP_PKEY_sign(pCtx, NULL, &sig_len, (const unsigned char *)digest, digest_len) > 0) {
    sig = malloc(sig_len);
    if (EVP_PKEY_sign(pCtx, sig, &sig_len, (const unsigned char *)digest, digest_len) > 0) {
      lua_pushlstring(L, (const char *)sig, sig_len);
      ret = 1;
    }
    free(sig);
  }

  return ret;
}

/* ========================================================================
 * luaL_Reg arrays
 * ======================================================================== */

luaL_Reg pkey_funcs[] = {
  { "is_private",         openssl_pkey_is_private1       },
  { "get_public",         openssl_pkey_get_public        },
#ifndef OPENSSL_NO_ENGINE
  { "set_engine",         openssl_pkey_set_engine        },
#endif

  { "export",             openssl_pkey_export            },
  { "parse",              openssl_pkey_parse             },
  { "bits",               openssl_pkey_bits              },

  { "ctx",                openssl_pkey_ctx               },
  { "encrypt",            openssl_pkey_encrypt           },
  { "decrypt",            openssl_pkey_decrypt           },
  { "sign",               openssl_sign                   },
  { "verify",             openssl_verify                 },

  { "seal",               openssl_seal                   },
  { "open",               openssl_open                   },

  { "derive",             openssl_derive                 },

  { "encapsulate",        openssl_encapsulate            },
  { "decapsulate",        openssl_decapsulate            },

#if defined(OPENSSL_SUPPORT_SM2) && OPENSSL_VERSION_NUMBER < 0x30000000
  { "as_sm2",             openssl_pkey_as_sm2            },
#endif
  { "missing_parameters", openssl_pkey_missing_parameters },
  /* retained for backward compatibility; new code should use missing_parameters */
  { "missing_paramaters", openssl_pkey_missing_parameters },

  { "__gc",               openssl_pkey_free              },
  { "__tostring",         auxiliar_tostring              },

  { NULL,                 NULL                           },
};

luaL_Reg pkey_ctx_funcs[] = {
  { "encrypt_init", openssl_pkey_ctx_encrypt_init },
  { "decrypt_init", openssl_pkey_ctx_decrypt_init },
  { "verify_init",  openssl_pkey_ctx_verify_init  },
  { "sign_init",    openssl_pkey_ctx_sign_init    },

  { "ctrl",         openssl_pkey_ctx_ctrl         },

  { "keygen",       openssl_pkey_ctx_keygen       },

  { "decrypt",      openssl_pkey_ctx_decrypt      },
  { "encrypt",      openssl_pkey_ctx_encrypt      },

  { "verify",       openssl_pkey_ctx_verify       },
  { "sign",         openssl_pkey_ctx_sign         },

  { "__gc",         openssl_pkey_ctx_free         },
  { "__tostring",   auxiliar_tostring             },

  { NULL,           NULL                          },
};

static const luaL_Reg R[] = {
  { "read",        openssl_pkey_read        },
  { "new",         openssl_pkey_new         },
  { "ctx_new",     openssl_pkey_ctx_new     },

  { "seal",        openssl_seal             },
  { "seal_init",   openssl_seal_init        },
  { "seal_update", openssl_seal_update      },
  { "seal_final",  openssl_seal_final       },
  { "open",        openssl_open             },
  { "open_init",   openssl_open_init        },
  { "open_update", openssl_open_update      },
  { "open_final",  openssl_open_final       },

  { "get_public",  openssl_pkey_get_public  },
#ifndef OPENSSL_NO_ENGINE
  { "set_engine",  openssl_pkey_set_engine  },
#endif
  { "is_private",  openssl_pkey_is_private1 },
  { "export",      openssl_pkey_export      },
  { "parse",       openssl_pkey_parse       },
  { "bits",        openssl_pkey_bits        },

  { "encrypt",     openssl_pkey_encrypt     },
  { "decrypt",     openssl_pkey_decrypt     },
  { "sign",        openssl_sign             },
  { "verify",      openssl_verify           },
  { "derive",      openssl_derive           },

  { "encapsulate", openssl_encapsulate      },
  { "decapsulate", openssl_decapsulate      },

#if defined(OPENSSL_SUPPORT_SM2) && OPENSSL_VERSION_NUMBER < 0x30000000
  { "as_sm2",      openssl_pkey_as_sm2      },
#endif

  { NULL,          NULL                     }
};

/* ========================================================================
 * luaopen_pkey - module entry point
 * ======================================================================== */

int
luaopen_pkey(lua_State *L)
{
  size_t i;

  auxiliar_newclass(L, "openssl.evp_pkey", pkey_funcs);
  auxiliar_newclass(L, "openssl.evp_pkey_ctx", pkey_ctx_funcs);

  lua_newtable(L);
  luaL_setfuncs(L, R, 0);

  for (i = 0; i < OSSL_NELEM(standard_name2type); i++) {
    lua_pushstring(L, standard_name2type[i].ptr);
    lua_pushinteger(L, standard_name2type[i].id);
    lua_rawset(L, -3);
  }

  return 1;
}

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
