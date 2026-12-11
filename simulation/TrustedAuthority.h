// Trusted Authority (README.md 3.3 / 5.2 / 5.5 / 5.6): registers devices,
// issues signed pseudonym credentials, keeps the protected
// pseudonym -> real-identity mapping for authorized tracing, and revokes.
// It is NOT on the radio medium and is not contacted per session: issuance
// is a direct (protected registration channel) call, and tracing happens
// only after a misbehaviour report from the gateway.
#pragma once

#include <map>
#include <set>
#include <string>
#include <vector>

#include "Common.h"

class TrustedAuthority : public cSimpleModule {
 public:
  struct Credential {
    bool ok = false;
    bool refusedRevoked = false;
    long pseudonym = -1;
    long serial = 0;
    simtime_t expiry = SIMTIME_ZERO;
    std::string realId;
  };

  // Enrolment (offline, before the simulation): returns the real device id.
  std::string enroll(int moduleId);
  // Issues a new pseudonym credential for a previously enrolled device.
  // Refused (ok=false, refusedRevoked=true) once the device is revoked.
  Credential issue(int moduleId);
  // A receiver (the gateway) reports implausible, validly protected data.
  void reportMisbehaviour(long pseudonym, int reporterId);
  // Ground truth for statistics: module id behind a pseudonym (-1 if none).
  int ownerOf(long pseudonym) const;

 protected:
  void initialize() override;
  void handleMessage(cMessage* msg) override;
  void finish() override;

 private:
  struct Mapping {
    std::string realId;
    int moduleId = -1;
    long serial = 0;
    simtime_t expiry = SIMTIME_ZERO;
  };
  void doTraceAndRevoke();

  simtime_t validity_, traceDelay_, backhaulDelay_;
  cModule* gateway_ = nullptr;
  cMessage* traceTimer_ = nullptr;
  simsignal_t reportToRevokeSignal_;

  std::map<int, std::string> realIdByModule_;
  std::map<long, Mapping> byPseudonym_;
  std::map<std::string, std::vector<long>> pseudonymsByRealId_;
  std::set<std::string> revokedRealIds_;
  std::set<long> reportedPseudonyms_;
  std::vector<std::pair<long, simtime_t>> pendingReports_;

  long nextPseudonym_ = 100000;
  long nextSerial_ = 1;
  long issued_ = 0, refused_ = 0, traces_ = 0, tracesCorrect_ = 0, revocations_ = 0;
};