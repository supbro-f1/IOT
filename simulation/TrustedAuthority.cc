#include "TrustedAuthority.h"

Define_Module(TrustedAuthority);

void TrustedAuthority::initialize() {
  validity_ = par("credentialValidity");
  traceDelay_ = par("traceDelay");
  backhaulDelay_ = par("backhaulDelay");
  traceTimer_ = new cMessage("trace");
  reportToRevokeSignal_ = registerSignal("reportToRevoke");
  gateway_ = getModuleByPath("^.gateway");
}

std::string TrustedAuthority::enroll(int moduleId) {
  Enter_Method_Silent();
  auto it = realIdByModule_.find(moduleId);
  if (it != realIdByModule_.end()) return it->second;
  char buf[32];
  std::snprintf(buf, sizeof(buf), "DEV-%04zu", realIdByModule_.size() + 1);
  realIdByModule_[moduleId] = buf;
  return buf;
}

TrustedAuthority::Credential TrustedAuthority::issue(int moduleId) {
  Enter_Method_Silent();
  Credential c;
  auto it = realIdByModule_.find(moduleId);
  if (it == realIdByModule_.end()) throw cRuntimeError("issue() for unenrolled device");
  c.realId = it->second;
  if (revokedRealIds_.count(c.realId)) {
    c.refusedRevoked = true;
    ++refused_;
    EV_INFO << "TA: credential refused, device " << c.realId << " is revoked\n";
    return c;
  }
  do {
    c.pseudonym = random128Hex(this);
  } while (byPseudonym_.count(c.pseudonym) != 0);  // never reuse a pseudonym
  c.serial = nextSerial_++;
  c.expiry = simTime() + validity_;
  c.ok = true;
  byPseudonym_[c.pseudonym] = {c.realId, moduleId, c.serial, c.expiry};
  pseudonymsByRealId_[c.realId].push_back(c.pseudonym);
  ++issued_;
  return c;
}

void TrustedAuthority::reportMisbehaviour(const std::string& pseudonym, int reporterId) {
  Enter_Method("reportMisbehaviour");
  if (!reportedPseudonyms_.insert(pseudonym).second) return;  // duplicate
  EV_INFO << "TA: misbehaviour report for pseudonym " << pseudonym
          << " from module " << reporterId << "\n";
  pendingReports_.push_back({pseudonym, simTime()});
  if (!traceTimer_->isScheduled()) scheduleAt(simTime() + traceDelay_, traceTimer_);
}

int TrustedAuthority::ownerOf(const std::string& pseudonym) const {
  auto it = byPseudonym_.find(pseudonym);
  return it == byPseudonym_.end() ? -1 : it->second.moduleId;
}

void TrustedAuthority::handleMessage(cMessage* msg) {
  ASSERT(msg == traceTimer_);
  doTraceAndRevoke();
}

void TrustedAuthority::doTraceAndRevoke() {
  // Phase 5.5/5.6 with the modelled mapping: trace pseudonym -> real id,
  // revoke that device, and send every pseudonym it was ever issued to the
  // gateway over the wired backhaul. The gateway checks its revocation
  // list before any expensive verification (cheap-first ordering).
  std::vector<std::string> newlyRevoked;
  for (auto& [pseudonym, reportedAt] : pendingReports_) {
    auto it = byPseudonym_.find(pseudonym);
    if (it == byPseudonym_.end()) continue;
    ++traces_;
    const std::string& realId = it->second.realId;
    // In this model the mapping lookup is exact; "correct" means it names
    // the module that actually sent the reported data.
    if (ownerOf(pseudonym) == it->second.moduleId) ++tracesCorrect_;
    EV_INFO << "TA: traced pseudonym " << pseudonym << " -> " << realId << ", revoking\n";
    if (revokedRealIds_.insert(realId).second) {
      ++revocations_;
      for (const std::string& p : pseudonymsByRealId_[realId]) newlyRevoked.push_back(p);
    }
    emit(reportToRevokeSignal_, simTime() - reportedAt);
  }
  pendingReports_.clear();
  if (newlyRevoked.empty() || !gateway_) return;
  auto* pkt = new RevocationPkt("revocation");
  pkt->pseudonyms = newlyRevoked;
  pkt->setByteLength(32 + 16 * (long)newlyRevoked.size());
  sendDirect(pkt, backhaulDelay_, SIMTIME_ZERO, gateway_, "backhaulIn");
}

void TrustedAuthority::finish() {
  recordScalar("credentialsIssued", issued_);
  recordScalar("credentialsRefusedRevoked", refused_);
  recordScalar("traces", traces_);
  recordScalar("tracesCorrect", tracesCorrect_);
  recordScalar("revokedDevices", revocations_);
  cancelAndDelete(traceTimer_);
  traceTimer_ = nullptr;
}