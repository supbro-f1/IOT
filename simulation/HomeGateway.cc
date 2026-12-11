// Home Gateway (README.md 3.2 / 5.3 / 10.3): the verifier and the centre
// of the home network, adapted from CL-CPPA's RSU + receiver pattern:
//  * a single CPU queue - signing, verification, ECDH and AES-GCM are
//    modelled as service times so gateway load vs number of devices can
//    be measured as queueing delay / CPU utilisation;
//  * cheap checks first (pending challenge, nonce, revocation list,
//    expiry, used pseudonym, cache lookup) BEFORE any RSA verification -
//    the ordering improvement taken from CL-CPPA Phase C, applied to the
//    gateway check list of README 5.3;
//  * a credential cache for short-lived pseudonyms (tag lookup skips the
//    TA-credential RSA verification) with expiry and revocation eviction;
//  * it re-broadcasts the TA revocation list (their RSU/CRL pattern) and
//    reports implausible (but validly protected) data to the TA for
//    tracing - plausibility is an external check, not cryptography.
#include <algorithm>
#include <deque>
#include <map>
#include <set>

#include "Common.h"
#include "Medium.h"
#include "TrustedAuthority.h"

class HomeGateway : public cSimpleModule, public RadioNode {
 public:
  double posX() const override { return x_; }
  double posY() const override { return y_; }
  ~HomeGateway() override;

 protected:
  int numInitStages() const override { return 2; }
  void initialize(int stage) override;
  void handleMessage(cMessage* msg) override;
  void finish() override;

 private:
  enum JobKind { JOB_CHALLENGE, JOB_AUTH, JOB_DATA };
  struct Job {
    AuthPkt* pkt = nullptr;
    JobKind kind = JOB_CHALLENGE;
    simtime_t enqueuedAt = SIMTIME_ZERO;
  };
  struct Pending {
    int deviceModule = -1;
    std::string nonceGw;
    std::string ephemeralPublicKey;
    simtime_t createdAt = SIMTIME_ZERO;
  };
  struct ActiveSession {
    long sessionId = -1;
    std::string pseudonym;
    std::string transcriptBinding;
    simtime_t expiresAt = SIMTIME_ZERO;
    long lastDataSequence = 0;
    long cacheTag = 0;
  };
  struct CacheEntry {
    std::string pseudonym;
    simtime_t expiry = SIMTIME_ZERO;
  };

  void enqueue(JobKind kind, AuthPkt* pkt);
  void tryStartService();
  simtime_t serviceTime(Job* job);
  simtime_t authCostUs(AuthPkt* pkt);
  simtime_t dataCostUs(AuthPkt* pkt);
  void finishService();
  void doChallenge(AuthPkt* pkt);
  Result doAuth(AuthPkt* pkt);
  Result doData(AuthPkt* pkt);
  Result decideAuth(AuthPkt* pkt, bool& cacheHit, std::string& pseudoOut);
  void recordDecision(AuthPkt* pkt, Result r);
  void broadcastRevocations();
  std::string pseudoByTag(long tag) const;
  void transmit(AuthPkt* pkt) { medium_->transmit(this, this, pkt); }

  Medium* medium_ = nullptr;
  TrustedAuthority* authority_ = nullptr;
  double x_ = 10, y_ = 7.5;
  int rsaBits_ = 3072;
  double slowdown_ = 1;
  bool cacheEnabled_ = true;
  std::string policy_ = "perSession";
  simtime_t challengeLifetime_, revocationInterval_, challengeMinInterval_, sessionLifetime_;
  std::map<int, simtime_t> lastChallengeAt_;
  long rateLimitedRequests_ = 0;
  long plausibleMax_ = 100;

  std::deque<Job*> queue_;
  Job* inService_ = nullptr;
  double busyTime_ = 0;
  cMessage* cpuDone_ = nullptr;
  cMessage* revokeTimer_ = nullptr;

  std::map<long, Pending> pending_;
  std::map<int, ActiveSession> active_;
  std::map<long, CacheEntry> cacheByTag_;
  std::set<std::string> usedPseudonyms_;
  std::set<std::string> revokedPseudonyms_;
  std::vector<std::string> latestRevoked_;
  std::map<std::string, long> rx_;

  long nextSession_ = 1;
  long nextTag_ = 700001;
  long challenges_ = 0, sessionsAccepted_ = 0, dataAccepted_ = 0;
  long cacheHits_ = 0, cacheMisses_ = 0, misbehaviourReports_ = 0;
  long revocationNotices_ = 0, revocationBroadcasts_ = 0;

  simsignal_t procDelaySignal_, queueSignal_;
};

Define_Module(HomeGateway);

HomeGateway::~HomeGateway() {
  if (cpuDone_) cancelAndDelete(cpuDone_);
  if (revokeTimer_) cancelAndDelete(revokeTimer_);
  for (auto* j : queue_) { delete j->pkt; delete j; }
  if (inService_) { delete inService_->pkt; delete inService_; }
}

void HomeGateway::initialize(int stage) {
  if (stage == 0) {
    medium_ = check_and_cast<Medium*>(getModuleByPath("^.medium"));
    authority_ = check_and_cast<TrustedAuthority*>(getModuleByPath("^.authority"));
    rsaBits_ = par("rsaKeyBits");
    slowdown_ = par("cpuSlowdown").doubleValue();
    cacheEnabled_ = par("enableCredentialCache").boolValue();
    policy_ = par("credentialPolicy").stdstringValue();
    challengeLifetime_ = par("challengeLifetime");
    revocationInterval_ = par("revocationInterval");
    challengeMinInterval_ = par("challengeMinInterval");
    sessionLifetime_ = par("sessionLifetime");
    plausibleMax_ = (long)par("plausibleMax").doubleValue();
    procDelaySignal_ = registerSignal("procDelay");
    queueSignal_ = registerSignal("queueLength");
    cpuDone_ = new cMessage("cpuDone");
    revokeTimer_ = new cMessage("revokeBroadcast");
    return;
  }
  x_ = medium_->par("houseWidth").doubleValue() / 2;
  y_ = medium_->par("houseHeight").doubleValue() / 2;
  medium_->registerNode(this, this, true);
  if (hasGUI()) {
    double s = getParentModule()->par("displayScale").doubleValue();
    getDisplayString().setTagArg("p", 0, x_ * s);
    getDisplayString().setTagArg("p", 1, y_ * s);
  }
}

void HomeGateway::handleMessage(cMessage* msg) {
  if (msg == cpuDone_) { finishService(); return; }
  if (msg == revokeTimer_) {
    broadcastRevocations();
    scheduleAt(simTime() + revocationInterval_, revokeTimer_);
    return;
  }
  if (auto* rev = dynamic_cast<RevocationPkt*>(msg)) {
    ++revocationNotices_;
    latestRevoked_ = rev->pseudonyms;
    for (const std::string& p : rev->pseudonyms) {
      revokedPseudonyms_.insert(p);
      for (auto it = cacheByTag_.begin(); it != cacheByTag_.end();) {
        if (it->second.pseudonym == p) it = cacheByTag_.erase(it); else ++it;
      }
      for (auto it = active_.begin(); it != active_.end();) {
        if (it->second.pseudonym == p) it = active_.erase(it); else ++it;
      }
    }
    delete rev;
    broadcastRevocations();
    if (!revokeTimer_->isScheduled()) scheduleAt(simTime() + revocationInterval_, revokeTimer_);
    return;
  }
  auto* pkt = check_and_cast<AuthPkt*>(msg);
  if (pkt->destModule != -1 && pkt->destModule != getId()) { delete pkt; return; }
  switch (pkt->kind) {
    case MK_REQ: {
      const int sourceId = pkt->radioSourceModule >= 0 ? pkt->radioSourceModule : pkt->originModule;
      auto it = lastChallengeAt_.find(sourceId);
      if (it != lastChallengeAt_.end() &&
          simTime() - it->second < challengeMinInterval_) {
        ++rateLimitedRequests_;
        delete pkt;
        return;
      }
      lastChallengeAt_[sourceId] = simTime();
      enqueue(JOB_CHALLENGE, pkt);
      break;
    }
    case MK_M2: enqueue(JOB_AUTH, pkt); break;
    case MK_DATA: enqueue(JOB_DATA, pkt); break;
    default: delete pkt; break;
  }
}

void HomeGateway::enqueue(JobKind kind, AuthPkt* pkt) {
  auto* job = new Job();
  job->pkt = pkt;
  job->kind = kind;
  job->enqueuedAt = simTime();
  queue_.push_back(job);
  emit(queueSignal_, (long)queue_.size() + (inService_ ? 1 : 0));
  tryStartService();
}

void HomeGateway::tryStartService() {
  if (inService_ || queue_.empty()) return;
  inService_ = queue_.front();
  queue_.pop_front();
  emit(queueSignal_, (long)queue_.size() + 1);
  simtime_t svc = serviceTime(inService_);
  busyTime_ += svc.dbl();
  scheduleAt(simTime() + svc, cpuDone_);
}

simtime_t HomeGateway::serviceTime(Job* job) {
  auto us = [&](double v) { return SimTime(v * 1e-6 * slowdown_); };
  switch (job->kind) {
    case JOB_CHALLENGE:
      return us(rsaSignUs(rsaBits_) + ecdhUs());
    case JOB_AUTH:
      return authCostUs(job->pkt);
    case JOB_DATA:
      return dataCostUs(job->pkt);
  }
  return us(cheapUs());
}

void HomeGateway::recordDecision(AuthPkt* pkt, Result r) {
  rx_[std::string(truthName(pkt->truth)) + ":" + resultName(r)]++;
}

std::string HomeGateway::pseudoByTag(long tag) const {
  auto it = cacheByTag_.find(tag);
  return it == cacheByTag_.end() ? std::string() : it->second.pseudonym;
}

simtime_t HomeGateway::authCostUs(AuthPkt* pkt) {
  auto us = [&](double v) { return SimTime(v * 1e-6 * slowdown_); };
  double t = cheapUs();
  auto itp = pending_.find(pkt->sessionId);
  if (itp == pending_.end()) return us(t);
  if (simTime() - itp->second.createdAt > challengeLifetime_) return us(t);
  if (pkt->nonceGw != itp->second.nonceGw || pkt->nonceDev.empty() ||
      pkt->ephemeralPublicKey.empty() || itp->second.ephemeralPublicKey.empty()) return us(t);
  std::string pseudo = pkt->cachedCred ? pseudoByTag(pkt->cacheTag) : pkt->pseudonym;
  if (!pseudo.empty() && revokedPseudonyms_.count(pseudo)) return us(t);
  if (!pkt->cachedCred && pkt->expiry <= simTime()) return us(t);
  if (policy_ != "shortLived" && !pseudo.empty() && usedPseudonyms_.count(pseudo)) return us(t);
  if (pkt->cachedCred) {
    auto itc = cacheByTag_.find(pkt->cacheTag);
    if (itc == cacheByTag_.end() || itc->second.expiry <= simTime()) return us(t);
    return us(t + rsaVerifyUs(rsaBits_) + rsaSignUs(rsaBits_) + ecdhUs() + hkdfUs() + aesUs());
  }
  t += rsaVerifyUs(rsaBits_);
  if (!pkt->credValid) return us(t);
  t += rsaVerifyUs(rsaBits_);
  if (!pkt->sigValid) return us(t);
  t += rsaSignUs(rsaBits_) + ecdhUs() + hkdfUs() + aesUs();
  return us(t);
}

simtime_t HomeGateway::dataCostUs(AuthPkt* pkt) {
  auto us = [&](double v) { return SimTime(v * 1e-6 * slowdown_); };
  double t = cheapUs();
  auto it = active_.find(pkt->originModule);
  if (it != active_.end() && it->second.sessionId == pkt->sessionId &&
      pkt->sequenceNumber > it->second.lastDataSequence) {
    t += aesUs();
    if (pkt->tagValid && pkt->aadBound) t += rsaVerifyUs(rsaBits_);
  }
  return us(t);
}

Result HomeGateway::decideAuth(AuthPkt* pkt, bool& cacheHit, std::string& pseudoOut) {
  cacheHit = false;
  pseudoOut.clear();
  auto itp = pending_.find(pkt->sessionId);
  if (itp == pending_.end())
    return pkt->truth == T_REPLAYED ? R_REPLAY : R_UNKNOWN_SESSION;
  if (simTime() - itp->second.createdAt > challengeLifetime_) {
    pending_.erase(itp);
    return R_REPLAY;
  }
  if (pkt->nonceGw != itp->second.nonceGw) return R_REPLAY;
  if (pkt->nonceDev.empty() || pkt->ephemeralPublicKey.empty() ||
      itp->second.ephemeralPublicKey.empty()) return R_BAD_SIG;
  std::string pseudo = pkt->cachedCred ? pseudoByTag(pkt->cacheTag) : pkt->pseudonym;
  if (!pseudo.empty() && revokedPseudonyms_.count(pseudo)) return R_REVOKED;
  if (!pkt->cachedCred && pkt->expiry <= simTime()) return R_EXPIRED;
  if (policy_ != "shortLived" && !pseudo.empty() && usedPseudonyms_.count(pseudo)) return R_REPLAY;
  if (pkt->cachedCred) {
    auto itc = cacheByTag_.find(pkt->cacheTag);
    if (itc == cacheByTag_.end() || itc->second.expiry <= simTime()) {
      ++cacheMisses_;
      return R_BAD_CRED;
    }
    cacheHit = true;
    pseudo = itc->second.pseudonym;
  } else {
    ++cacheMisses_;
    if (!pkt->credValid) return R_BAD_CRED;
  }
  if (!pkt->sigValid) return R_BAD_SIG;
  pseudoOut = pseudo;
  return RES_OK;
}

Result HomeGateway::doAuth(AuthPkt* pkt) {
  bool cacheHit = false;
  std::string pseudo;
  Result r = decideAuth(pkt, cacheHit, pseudo);
  if (r != RES_OK) return r;

  auto itp = pending_.find(pkt->sessionId);
  int deviceModule = itp->second.deviceModule;
  const std::string qGw = itp->second.ephemeralPublicKey;
  pending_.erase(itp);
  if (!pseudo.empty()) usedPseudonyms_.insert(pseudo);

  long tag = pkt->cachedCred ? pkt->cacheTag : 0;
  const std::string binding = makeTranscriptBinding(pkt->sessionId, pkt->nonceGw,
      pkt->nonceDev, qGw, pkt->ephemeralPublicKey,
      pseudo, pkt->credentialSerial, tag);
  if (!pkt->cachedCred && cacheEnabled_ && policy_ == "shortLived") {
    tag = nextTag_++;
    cacheByTag_[tag] = CacheEntry();
    cacheByTag_[tag].pseudonym = pseudo;
    cacheByTag_[tag].expiry = pkt->expiry;
  }
  ActiveSession sess;
  sess.sessionId = pkt->sessionId;
  sess.pseudonym = pseudo;
  sess.transcriptBinding = binding;
  sess.expiresAt = simTime() + sessionLifetime_;
  sess.cacheTag = tag;
  active_[deviceModule] = sess;
  ++sessionsAccepted_;
  if (cacheHit) ++cacheHits_;

  auto* m3 = new AuthPkt("M3");
  m3->kind = MK_M3;
  m3->destModule = deviceModule;
  m3->originModule = getId();
  m3->sessionId = pkt->sessionId;
  m3->transcriptBinding = binding;
  m3->cacheTag = tag;
  m3->sigValid = true;
  m3->setByteLength(m3Bytes(rsaBits_, tag != 0));
  transmit(m3);

  auto* m4 = new AuthPkt("M4");
  m4->kind = MK_M4;
  m4->destModule = deviceModule;
  m4->originModule = getId();
  m4->sessionId = pkt->sessionId;
  m4->transcriptBinding = binding;
  m4->aadBound = true;
  m4->tagValid = true;
  m4->setByteLength(m4Bytes());
  transmit(m4);
  if (hasGUI()) bubble("authenticated");
  return RES_OK;
}

Result HomeGateway::doData(AuthPkt* pkt) {
  auto it = active_.find(pkt->originModule);
  if (it == active_.end()) return R_NO_SESSION;
  if (it->second.expiresAt <= simTime()) { active_.erase(it); return R_NO_SESSION; }
  if (it->second.sessionId != pkt->sessionId ||
      it->second.transcriptBinding != pkt->transcriptBinding) return R_BAD_SESSION;
  if (pkt->sequenceNumber <= it->second.lastDataSequence) return R_REPLAY;
  if (!pkt->aadBound || !pkt->tagValid) return R_BAD_TAG;
  if (!pkt->sigValid) return R_BAD_SIG;
  it->second.lastDataSequence = pkt->sequenceNumber;
  ++dataAccepted_;
  if (!pkt->plausible) {
    ++misbehaviourReports_;
    authority_->reportMisbehaviour(it->second.pseudonym, getId());
  }
  return RES_OK;
}

void HomeGateway::doChallenge(AuthPkt* pkt) {
  for (auto it = pending_.begin(); it != pending_.end();) {
    if (it->second.deviceModule == pkt->originModule) it = pending_.erase(it); else ++it;
  }
  long sid = nextSession_++;
  std::string nonce = random128Hex(this);
  Pending p;
  p.deviceModule = pkt->originModule;
  p.nonceGw = nonce;
  p.ephemeralPublicKey = random128Hex(this); // Q_G for this session
  p.createdAt = simTime();
  pending_[sid] = p;
  ++challenges_;
  auto* m1 = new AuthPkt("M1");
  m1->kind = MK_M1;
  m1->destModule = pkt->originModule;
  m1->originModule = getId();
  m1->sessionId = sid;
  m1->nonceGw = nonce;
  m1->ephemeralPublicKey = p.ephemeralPublicKey;
  m1->sigValid = true;
  m1->setByteLength(m1Bytes(rsaBits_));
  transmit(m1);
}

void HomeGateway::finishService() {
  Job* job = inService_;
  inService_ = nullptr;
  emit(procDelaySignal_, simTime() - job->enqueuedAt);
  AuthPkt* pkt = job->pkt;
  Result r = RES_OK;
  switch (job->kind) {
    case JOB_CHALLENGE: doChallenge(pkt); break;
    case JOB_AUTH: r = doAuth(pkt); recordDecision(pkt, r); break;
    case JOB_DATA: r = doData(pkt); recordDecision(pkt, r); break;
  }
  delete pkt;
  delete job;
  tryStartService();
}

void HomeGateway::broadcastRevocations() {
  if (latestRevoked_.empty()) return;
  auto* pkt = new AuthPkt("REVLIST");
  pkt->kind = MK_REVLIST;
  pkt->destModule = -1;
  pkt->originModule = getId();
  pkt->setByteLength(32 + 16 * (long)latestRevoked_.size());
  ++revocationBroadcasts_;
  transmit(pkt);
}

void HomeGateway::finish() {
  for (auto& [name, v] : rx_) recordScalar(("rx:" + name).c_str(), v);
  recordScalar("challengesIssued", challenges_);
  recordScalar("sessionsAccepted", sessionsAccepted_);
  recordScalar("dataAccepted", dataAccepted_);
  recordScalar("cacheHits", cacheHits_);
  recordScalar("cacheMisses", cacheMisses_);
  recordScalar("misbehaviourReports", misbehaviourReports_);
  recordScalar("revocationNotices", revocationNotices_);
  recordScalar("revocationBroadcasts", revocationBroadcasts_);
  recordScalar("rateLimitedRequests", rateLimitedRequests_);
  double t = simTime().dbl();
  recordScalar("cpuUtilization", t > 0 ? busyTime_ / t : 0);
}