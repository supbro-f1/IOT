// Shared types for the Smart Home IoT authentication simulation.
//
// Adapted in structure (not in cryptography) from the CL-CPPA-VANETs
// simulation: a broadcast medium, ground-truth labels used only for
// statistics, and modelled CPU service times. The protocol modelled here
// is the one in ../../README.md sections 5 and 8-10: RSA-PSS signatures,
// ECDH P-256 key agreement, HKDF-SHA-256, AES-128-GCM, rotating pseudonyms,
// gateway credential caching, TA tracing and revocation.
//
// IMPORTANT (honesty about the model): there is NO real RSA/ECDH/AES code
// in this simulation yet. "sigValid" / "credValid" / "tagValid" record
// whether the sender possessed the key that a real verification would
// need, so the modelled verifier reaches the same accept/reject outcome
// a real RSA-PSS / AES-GCM verification would reach. CPU times are
// ASSUMED desktop-class timings (below) multiplied by a per-module
// cpuSlowdown for constrained devices. Replace them with measurements
// from a benchmark program (see simulation/README.md) before quoting
// any number as a measurement.
#pragma once

#include <omnetpp.h>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

using namespace omnetpp;

// Simulation RNG only: models fresh 128-bit values; not a production CSPRNG.
inline std::string random128Hex(cComponent* component) {
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (int i = 0; i < 4; ++i)
    out << std::setw(8) << component->getRNG(0)->intRand();
  return out.str();
}

// Protocol message kinds (README.md section 5.3-5.4)
enum MsgKind {
  MK_REQ = 0,    // device -> gateway: request a challenge (unauthenticated trigger)
  MK_M1,         // gateway -> device: {N_G, Q_G, SID, sigma_G}
  MK_M2,         // device -> gateway: credential + {N_D, Q_D, sigma_D} (or cached tag)
  MK_M3,         // gateway -> device: {SID, sigma_G2} (+ 4 B cache tag in cached mode)
  MK_M4,         // gateway -> device: AES-GCM confirmation
  MK_DATA,       // device -> gateway: AES-GCM protected telemetry / command
  MK_REVLIST,    // gateway -> all: revoked pseudonym list (their "CRL" pattern)
  MK_COUNT
};

// Ground truth of a packet. Used ONLY for statistics; receivers decide
// from the modelled verification outcome, never from this field.
enum Truth {
  T_HONEST = 0,
  T_FORGED,      // impersonator without a TA credential / device key
  T_REPLAYED,    // overheard M2 re-sent later (replayer)
  T_MODIFIED,    // overheard data altered after AES-GCM encryption (modifier)
  T_MISBEHAVING, // validly protected but implausible sensor data (insider)
  T_REVOKED,     // attempt by a device whose pseudonym was revoked
  T_ROGUE_GATEWAY, // fake M1 challenge signed by an attacker
  T_COUNT
};

inline const char* truthName(int t) {
  static const char* n[] = {"honest", "forged", "replayed", "modified", "misbehaving", "revoked", "rogueGateway"};
  return t >= 0 && t < T_COUNT ? n[t] : "?";
}

enum Result {
  RES_OK = 0,
  R_BAD_CRED,        // TA credential signature invalid / unknown cache tag
  R_BAD_SIG,         // RSA-PSS signature does not verify
  R_REPLAY,          // stale challenge, wrong gateway nonce, or used pseudonym
  R_REVOKED,         // pseudonym is on the gateway revocation list
  R_EXPIRED,         // credential expired
  R_UNKNOWN_SESSION, // no pending challenge for this SID
  R_BAD_TAG,         // AES-GCM tag invalid (modified ciphertext)
  R_NO_SESSION,      // data received without an established session
  R_BAD_SESSION,     // data packet belongs to a different/old session
  R_COUNT
};

inline const char* resultName(int r) {
  static const char* n[] = {"ok", "badCredential", "badSignature", "replay",
                            "revoked", "expired", "unknownSession", "badTag", "noSession", "badSession"};
  return r >= 0 && r < R_COUNT ? n[r] : "?";
}

// One protocol flight on the air. Field sizes follow README.md section 9
// (16 B nonce/SID/pseudonym, 65 B ECDH P-256 point, RSA signature =
// keyBits/8 bytes) so byte counts in the simulation match the report.
class AuthPkt : public cPacket {
 public:
  int kind = MK_REQ;
  int truth = T_HONEST;
  int destModule = -1;    // modelled link-layer addressing (broadcast medium)
  int originModule = -1;  // claimed protocol origin; not trusted for rate limiting
  int radioSourceModule = -1; // set by Medium from the actual transmitting module
  long sessionId = -1;
  long sequenceNumber = 0; // monotonic per-session DATA sequence
  std::string nonceGw;
  std::string nonceDev;
  std::string ephemeralPublicKey; // Q_G in M1; Q_D in M2
  std::string transcriptBinding;  // model token for the SHA-256 transcript hash
  std::string pseudonym;  // 128-bit random value; full mode only
  long cacheTag = 0;      // cached mode only (4 B on the wire, see below)
  long credentialSerial = 0;
  simtime_t expiry = SIMTIME_ZERO;
  bool cachedCred = false;
  bool sigValid = true;   // RSA-PSS verification outcome (modelled)
  bool credValid = true;  // TA credential verification outcome (modelled)
  bool tagValid = true;   // AES-GCM tag outcome (modelled)
  bool aadBound = true;   // SID + transcript hash are authenticated as AEAD AAD
  bool plausible = true;  // external plausibility of sensor data (not crypto)
  int tagValue = 0;       // sensor reading carried by MK_DATA

  explicit AuthPkt(const char* name = nullptr) : cPacket(name) {}
  AuthPkt(const AuthPkt&) = default;
  AuthPkt* dup() const override { return new AuthPkt(*this); }
};

// Deterministic transcript token used only by this discrete-event model.
// A real implementation must use SHA-256 over the canonical, length-prefixed
// transcript and include the digest in RSA-PSS signed data / AES-GCM AAD.
inline std::string makeTranscriptBinding(long sid, const std::string& nonceGw,
                                         const std::string& nonceDev,
                                         const std::string& qGw,
                                         const std::string& qDev,
                                         const std::string& pseudonym,
                                         long serial, long cacheTag) {
  std::ostringstream out;
  out << sid << ':' << nonceGw << ':' << nonceDev << ':' << qGw << ':'
      << qDev << ':';
  if (cacheTag != 0) out << "cache:" << cacheTag;
  else out << pseudonym << ':' << serial;
  return out.str();
}

// Pseudonym revocation list, TA -> gateway over the wired backhaul.
// (Adapted from the CL-CPPA signed CRL; here the gateway is the verifier,
//  so the list is checked at the gateway, not broadcast to devices for
//  their own verification. The gateway still re-broadcasts it on air.)
class RevocationPkt : public cPacket {
 public:
  std::vector<std::string> pseudonyms;
  explicit RevocationPkt(const char* name = nullptr) : cPacket(name) {}
  RevocationPkt(const RevocationPkt&) = default;
  RevocationPkt* dup() const override { return new RevocationPkt(*this); }
};

// Anything with a position in the house that the medium can reach.
class RadioNode {
 public:
  virtual ~RadioNode() = default;
  virtual double posX() const = 0;
  virtual double posY() const = 0;
};

// ---- Wire sizes (README.md section 9.1-9.6) -------------------------------
inline int sigBytes(int rsaBits) { return rsaBits / 8; }
inline int pubBytes(int rsaBits) { return rsaBits / 8; }
inline int m1Bytes(int rsaBits) { return 16 + 65 + 16 + sigBytes(rsaBits); }
inline int m2FullBytes(int rsaBits) {
  int cred = 16 + pubBytes(rsaBits) + 8 + 16;  // pseudonym+PK+expiry+serial
  // TA signature + N_G + SID + N_D + Q_D + device signature.
  return cred + sigBytes(rsaBits) + 16 + 16 + 16 + 65 + sigBytes(rsaBits);
}
// Cached mode: credential + TA signature are replaced by a 4-byte cache tag
// (the same idea as CL-CPPA cached beacons). This corrects README 9.6:
// the pseudonym reference cannot simply be dropped, or the gateway could
// not find the cache entry; a tag is the cheap way to keep it.
inline int m2CachedBytes(int rsaBits) { return 4 + 16 + 16 + 65 + sigBytes(rsaBits); }
inline int m3Bytes(int rsaBits, bool withTag) { return 16 + 32 + sigBytes(rsaBits) + (withTag ? 4 : 0); }
inline int m4Bytes() { return 16 + 32 + 16 + 12 + 16; }  // SID + transcript hash + ciphertext + IV + tag
inline int dataBytes(int rsaBits, int payloadBytes) {
  return 16 + 32 + 8 + payloadBytes + 12 + 16 + sigBytes(rsaBits);
} // SID + transcript + sequence + ciphertext + IV + tag + RSA-PSS signature

// ---- ASSUMED desktop CPU timings (microseconds) ----------------------------
// NOT measurements. Order-of-magnitude OpenSSL-class values, to be replaced
// by a benchmark of the real implementation (future work, README.md 10.9).
// RSA-3072 is used in the report; RSA-2048 is the comparison experiment.
inline double rsaSignUs(int rsaBits) { return rsaBits <= 2048 ? 650.0 : 1900.0; }
inline double rsaVerifyUs(int rsaBits) { return rsaBits <= 2048 ? 45.0 : 140.0; }
inline double ecdhUs() { return 85.0; }    // one P-256 scalar multiplication
inline double hkdfUs() { return 3.0; }
inline double aesUs() { return 2.0; }     // one small AES-128-GCM operation
inline double cheapUs() { return 0.5; }   // expiry/revocation/cache/replay lookups