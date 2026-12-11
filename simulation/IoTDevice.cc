// Smart-home IoT device (README.md 3.1 / 5.2-5.4 / 10.2).
// State machine of the four-message mutual authentication:
//   REQ -> wait M1 -> verify gateway RSA-PSS (device CPU queue)
//       -> sign M2 (RSA-PSS + ECDH gen/calc + HKDF, device CPU queue)
//       -> wait M3 -> verify gateway RSA-PSS -> wait M4 -> AES-GCM decrypt
//       -> established: periodic AES-GCM protected data to the gateway.
// Credential policy (the README 9.6 / 11.1 trade-off):
//   perSession  - a new pseudonym credential from the TA for every session
//                 (stronger unlinkability, full 1273 B M2 for RSA-3072);
//   shortLived  - reuse the credential for up to credentialLifetimeSessions
//                 sessions; after the first full presentation the device
//                 presents only the gateway's 4-byte cache tag (cached mode)
//                 if the gateway issued one, saving the TA verification.
// role = misbehaving: a legitimate device that, once, sends validly
// protected but implausible sensor data (999). Cryptography accepts it;
// the gateway's external plausibility check reports it for tracing.
#include <deque>

#include "Common.h"
#include "Medium.h"
#include "TrustedAuthority.h"

class IoTDevice : public cSimpleModule, public RadioNode {
 public:
  double posX() const override { return x_; }
  double posY() const override { return y_; }
  ~IoTDevice() override;

 protected:
  int numInitStages() const override { return 2; }
  void initialize(int stage) override;
  void handleMessage(cMessage* msg) override;
  void finish() override;

 private:
  enum State { ST_IDLE, ST_WAIT_M1, ST_WAIT_M3, ST_WAIT_M4, ST_ESTABLISHED };
  enum JobKind { JOB_VERIFY_M1, JOB_SIGN_M2, JOB_VERIFY_M3, JOB_DECRYPT_M4, JOB_ENCRYPT_DATA };
  struct Job {
    AuthPkt* pkt = nullptr;
    JobKind kind = JOB_VERIFY_M1;
    simtime_t enqueuedAt = SIMTIME_ZERO;
    long generation = 0;
  };

  void startSession();
  bool obtainCredential();
  void abortSession(const char* why, simtime_t retryDelay);
  void enqueue(JobKind kind, AuthPkt* pkt);
  void tryStartService();
  simtime_t serviceTime(Job* job);
  void finishService(Job* job);
  void transmit(AuthPkt* pkt) { medium_->transmit(this, this, pkt); }
  void scheduleSessionStart(simtime_t delay) {
    if (startTimer_->isScheduled()) cancelEvent(startTimer_);
    scheduleAt(simTime() + delay, startTimer_);
  }

  std::string role_, policy_, realId_;
  Medium* medium_ = nullptr;
  TrustedAuthority* authority_ = nullptr;
  int gatewayId_ = -1;
  int rsaBits_ = 3072;
  double x_ = 2, y_ = 2, slowdown_ = 8;
  simtime_t telemetryInterval_, sessionDuration_, authTimeout_, misbehaveAt_;
  int payloadBytes_ = 32;
  int credLifetimeSessions_ = 5;
  long normalReadingMax_ = 80;

  State state_ = ST_IDLE;
  long generation_ = 0;
  simtime_t sessionStart_;
  long sessionId_ = -1;

  std::string pseudonym_;
  std::string gatewayEphemeralKey_;
  std::string transcriptBinding_;
  long nextDataSequence_ = 1;
  long serial_ = 0;
  long cacheTag_ = 0;
  simtime_t credExpiry_ = SIMTIME_ZERO;
  int credUsesLeft_ = 0;
  bool revokedAttempt_ = false;

  std::deque<Job*> queue_;
  Job* inService_ = nullptr;
  double busyTime_ = 0;
  bool misbehaved_ = false;

  cMessage *startTimer_ = nullptr, *authTimeoutTimer_ = nullptr;
  cMessage *dataTimer_ = nullptr, *sessionEndTimer_ = nullptr, *cpuDone_ = nullptr;

  long authAttempts_ = 0, sessionsCompleted_ = 0, timeouts_ = 0, verifyFailures_ = 0;
  long rogueGatewayRejects_ = 0;
  long dataSent_ = 0, bytesSent_ = 0;
  long credentialsObtained_ = 0, credentialReuses_ = 0, cachedPresentations_ = 0;
  long maxUsesPerCredential_ = 0;
  int usesOfCurrentCred_ = 0;

  simsignal_t authDelaySignal_, queueSignal_;
};

Define_Module(IoTDevice);

IoTDevice::~IoTDevice() {
  for (auto* t : {startTimer_, authTimeoutTimer_, dataTimer_, sessionEndTimer_, cpuDone_})
    if (t) cancelAndDelete(t);
  for (auto* j : queue_) { delete j->pkt; delete j; }
  if (inService_) { delete inService_->pkt; delete inService_; }
}

void IoTDevice::initialize(int stage) {
  if (stage == 0) {
    role_ = par("role").stdstringValue();
    policy_ = par("credentialPolicy").stdstringValue();
    rsaBits_ = par("rsaKeyBits");
    slowdown_ = par("cpuSlowdown").doubleValue();
    telemetryInterval_ = par("telemetryInterval");
    sessionDuration_ = par("sessionDuration");
    authTimeout_ = par("authTimeout");
    misbehaveAt_ = par("misbehaveAt");
    payloadBytes_ = par("payloadBytes");
    credLifetimeSessions_ = par("credentialLifetimeSessions");
    normalReadingMax_ = (long)par("normalReadingMax").doubleValue();
    medium_ = check_and_cast<Medium*>(getModuleByPath("^.medium"));
    authority_ = check_and_cast<TrustedAuthority*>(getModuleByPath("^.authority"));
    gatewayId_ = getModuleByPath("^.gateway")->getId();
    authDelaySignal_ = registerSignal("authDelay");
    queueSignal_ = registerSignal("queueLength");
    startTimer_ = new cMessage("start");
    authTimeoutTimer_ = new cMessage("authTimeout");
    dataTimer_ = new cMessage("data");
    sessionEndTimer_ = new cMessage("sessionEnd");
    cpuDone_ = new cMessage("cpuDone");
    return;
  }
  double houseW = medium_->par("houseWidth").doubleValue();
  double houseH = medium_->par("houseHeight").doubleValue();
  int idx = getIndex() + (role_ == "misbehaving" ? 37 : 0);
  double col = idx % 5, row = (idx / 5) % 5;
  x_ = 2 + col * (houseW - 4) / 4;
  y_ = 2 + row * (houseH - 4) / 4;
  medium_->registerNode(this, this, true);
  realId_ = authority_->enroll(getId());
  scheduleSessionStart(uniform(0.05, 1.0) + 0.05 * getIndex());
  if (hasGUI()) {
    double s = getParentModule()->par("displayScale").doubleValue();
    getDisplayString().setTagArg("p", 0, x_ * s);
    getDisplayString().setTagArg("p", 1, y_ * s);
    if (role_ == "misbehaving") getDisplayString().setTagArg("i", 1, "red");
  }
}

bool IoTDevice::obtainCredential() {
  auto cred = authority_->issue(getId());
  if (!cred.ok) {
    revokedAttempt_ = true;
    return false;
  }
  pseudonym_ = cred.pseudonym;
  serial_ = cred.serial;
  credExpiry_ = cred.expiry;
  cacheTag_ = 0;
  credUsesLeft_ = credLifetimeSessions_;
  usesOfCurrentCred_ = 0;
  revokedAttempt_ = false;
  ++credentialsObtained_;
  return true;
}

void IoTDevice::startSession() {
  if (state_ == ST_ESTABLISHED) return;
  ++generation_;
  state_ = ST_WAIT_M1;
  sessionStart_ = simTime();
  sessionId_ = -1;
  ++authAttempts_;

  bool canReuse = policy_ == "shortLived" && !pseudonym_.empty() && !revokedAttempt_
                  && credUsesLeft_ > 0 && credExpiry_ > simTime();
  if (!canReuse) obtainCredential();
  // (reuse is counted once, when the M2 is actually presented)

  auto* req = new AuthPkt("REQ");
  req->kind = MK_REQ;
  req->destModule = gatewayId_;
  req->originModule = getId();
  req->truth = revokedAttempt_ ? T_REVOKED : T_HONEST;
  req->setByteLength(32);
  bytesSent_ += req->getByteLength();
  transmit(req);
  if (authTimeoutTimer_->isScheduled()) cancelEvent(authTimeoutTimer_);
  scheduleAt(simTime() + authTimeout_, authTimeoutTimer_);
}

void IoTDevice::abortSession(const char* why, simtime_t retryDelay) {
  EV_INFO << realId_ << ": session aborted (" << why << ")\n";
  ++generation_;
  for (auto* j : queue_) { delete j->pkt; delete j; }
  queue_.clear();
  emit(queueSignal_, inService_ ? 1 : 0);
  state_ = ST_IDLE;
  sessionId_ = -1;
  if (authTimeoutTimer_->isScheduled()) cancelEvent(authTimeoutTimer_);
  scheduleSessionStart(retryDelay);
}

void IoTDevice::enqueue(JobKind kind, AuthPkt* pkt) {
  auto* job = new Job();
  job->pkt = pkt;
  job->kind = kind;
  job->enqueuedAt = simTime();
  job->generation = generation_;
  queue_.push_back(job);
  emit(queueSignal_, (long)queue_.size() + (inService_ ? 1 : 0));
  tryStartService();
}

void IoTDevice::tryStartService() {
  if (inService_ || queue_.empty()) return;
  inService_ = queue_.front();
  queue_.pop_front();
  emit(queueSignal_, (long)queue_.size() + 1);
  simtime_t svc = serviceTime(inService_);
  busyTime_ += svc.dbl();
  scheduleAt(simTime() + svc, cpuDone_);
}

simtime_t IoTDevice::serviceTime(Job* job) {
  auto us = [&](double v) { return SimTime(v * 1e-6 * slowdown_); };
  switch (job->kind) {
    case JOB_VERIFY_M1:
    case JOB_VERIFY_M3: return us(rsaVerifyUs(rsaBits_));
    case JOB_SIGN_M2: return us(rsaSignUs(rsaBits_) + 2 * ecdhUs() + hkdfUs());
    case JOB_DECRYPT_M4:
    case JOB_ENCRYPT_DATA: return us(rsaSignUs(rsaBits_) + aesUs());
  }
  return us(cheapUs());
}

void IoTDevice::handleMessage(cMessage* msg) {
  if (msg == cpuDone_) {
    Job* job = inService_;
    inService_ = nullptr;
    if (job) { finishService(job); delete job; }
    tryStartService();
    return;
  }
  if (msg == startTimer_) {
    if (state_ == ST_IDLE) startSession();
    return;
  }
  if (msg == authTimeoutTimer_) {
    if (state_ == ST_WAIT_M1 || state_ == ST_WAIT_M3 || state_ == ST_WAIT_M4) {
      ++timeouts_;
      abortSession("timeout", uniform(0.5, 2.0));
    }
    return;
  }
  if (msg == sessionEndTimer_) {
    if (state_ == ST_ESTABLISHED) {
      state_ = ST_IDLE;
      if (dataTimer_->isScheduled()) cancelEvent(dataTimer_);
      scheduleSessionStart(uniform(0.5, 2.0));
    }
    return;
  }
  if (msg == dataTimer_) {
    if (state_ != ST_ESTABLISHED) return;
    auto* pkt = new AuthPkt("DATA");
    pkt->kind = MK_DATA;
    pkt->destModule = gatewayId_;
    pkt->originModule = getId();
    pkt->sessionId = sessionId_;
    pkt->sequenceNumber = nextDataSequence_++;
    pkt->transcriptBinding = transcriptBinding_;
    pkt->aadBound = true;
    pkt->sigValid = true; // modelled RSA-PSS signature over SID, TH, sequence and protected record
    pkt->tagValid = true;
    pkt->tagValue = (int)intrand(normalReadingMax_ + 1);
    if (role_ == "misbehaving" && !misbehaved_ && simTime() >= misbehaveAt_) {
      pkt->plausible = false;
      pkt->truth = T_MISBEHAVING;
      pkt->tagValue = 999;
      misbehaved_ = true;
      EV_INFO << realId_ << ": sending implausible sensor reading\n";
    }
    pkt->setByteLength(dataBytes(rsaBits_, payloadBytes_));
    enqueue(JOB_ENCRYPT_DATA, pkt);
    scheduleAt(simTime() + telemetryInterval_ * uniform(0.9, 1.1), dataTimer_);
    return;
  }

  auto* pkt = check_and_cast<AuthPkt*>(msg);
  if (pkt->kind == MK_REVLIST) { delete pkt; return; }
  if (pkt->destModule != getId()) { delete pkt; return; }
  switch (pkt->kind) {
    case MK_M1:
      if (state_ != ST_WAIT_M1) { delete pkt; return; }
      enqueue(JOB_VERIFY_M1, pkt);
      break;
    case MK_M3:
      if (state_ != ST_WAIT_M3) { delete pkt; return; }
      enqueue(JOB_VERIFY_M3, pkt);
      break;
    case MK_M4:
      // M3 and M4 are sent back to back by the gateway, but M3 is only
      // verified asynchronously in the device CPU queue. Buffer M4 behind
      // the M3 job (FIFO queue) instead of dropping it - a real device
      // would hold the confirmation until the signature check finished.
      // If the M3 check fails, abortSession() bumps the generation and
      // this queued M4 job becomes stale and is discarded on completion.
      if (state_ != ST_WAIT_M4 && state_ != ST_WAIT_M3) { delete pkt; return; }
      enqueue(JOB_DECRYPT_M4, pkt);
      break;
    default:
      delete pkt;
      break;
  }
}

void IoTDevice::finishService(Job* job) {
  AuthPkt* pkt = job->pkt;
  job->pkt = nullptr;
  if (job->generation != generation_) { delete pkt; return; }

  switch (job->kind) {
    case JOB_VERIFY_M1: {
      if (!pkt->sigValid) {
        ++verifyFailures_;
        if (pkt->truth == T_ROGUE_GATEWAY) ++rogueGatewayRejects_;
        delete pkt;
        abortSession("bad gateway signature in M1", uniform(0.5, 2.0));
        return;
      }
      sessionId_ = pkt->sessionId;
      std::string nonceGw = pkt->nonceGw;
      gatewayEphemeralKey_ = pkt->ephemeralPublicKey;
      delete pkt;
      state_ = ST_WAIT_M3;

      bool useCached = policy_ == "shortLived" && cacheTag_ != 0 && !revokedAttempt_
                       && credExpiry_ > simTime();
      bool reuseFull = !useCached && policy_ == "shortLived" && !pseudonym_.empty()
                       && credUsesLeft_ > 0 && !revokedAttempt_ && credentialsObtained_ > 0
                       && usesOfCurrentCred_ > 0;
      auto* m2 = new AuthPkt("M2");
      m2->kind = MK_M2;
      m2->destModule = gatewayId_;
      m2->originModule = getId();
      m2->sessionId = sessionId_;
      m2->nonceGw = nonceGw;
      m2->nonceDev = random128Hex(this);
      m2->ephemeralPublicKey = random128Hex(this); // Q_D
      m2->truth = revokedAttempt_ ? T_REVOKED : T_HONEST;
      m2->sigValid = true;
      m2->credValid = !revokedAttempt_;
      if (useCached) {
        m2->cachedCred = true;
        m2->cacheTag = cacheTag_;
        m2->pseudonym = pseudonym_;
        m2->setByteLength(m2CachedBytes(rsaBits_));
        ++cachedPresentations_;
      } else {
        m2->cachedCred = false;
        m2->pseudonym = pseudonym_;
        m2->credentialSerial = serial_;
        m2->expiry = credExpiry_;
        m2->setByteLength(m2FullBytes(rsaBits_));
        if (reuseFull) ++credentialReuses_;
      }
      transcriptBinding_ = makeTranscriptBinding(sessionId_, m2->nonceGw,
          m2->nonceDev, gatewayEphemeralKey_, m2->ephemeralPublicKey,
          pseudonym_, serial_, useCached ? cacheTag_ : 0);
      ++usesOfCurrentCred_;
      maxUsesPerCredential_ = std::max(maxUsesPerCredential_, (long)usesOfCurrentCred_);
      if (credUsesLeft_ > 0) --credUsesLeft_;
      enqueue(JOB_SIGN_M2, m2);
      break;
    }
    case JOB_SIGN_M2:
      bytesSent_ += pkt->getByteLength();
      transmit(pkt);
      break;
    case JOB_VERIFY_M3:
      if (!pkt->sigValid || pkt->sessionId != sessionId_ ||
          pkt->transcriptBinding != transcriptBinding_) {
        ++verifyFailures_;
        delete pkt;
        abortSession("bad gateway confirmation in M3", uniform(0.5, 2.0));
        return;
      }
      if (pkt->cacheTag != 0) cacheTag_ = pkt->cacheTag;
      delete pkt;
      state_ = ST_WAIT_M4;
      break;
    case JOB_DECRYPT_M4:
      if (!pkt->tagValid || !pkt->aadBound ||
          pkt->sessionId != sessionId_ ||
          pkt->transcriptBinding != transcriptBinding_) {
        ++verifyFailures_;
        delete pkt;
        abortSession("bad AES-GCM tag in M4", uniform(0.5, 2.0));
        return;
      }
      delete pkt;
      state_ = ST_ESTABLISHED;
      ++sessionsCompleted_;
      emit(authDelaySignal_, simTime() - sessionStart_);
      if (authTimeoutTimer_->isScheduled()) cancelEvent(authTimeoutTimer_);
      scheduleAt(simTime() + sessionDuration_, sessionEndTimer_);
      scheduleAt(simTime() + telemetryInterval_ * uniform(0.9, 1.1), dataTimer_);
      if (hasGUI()) bubble("session established");
      break;
    case JOB_ENCRYPT_DATA:
      ++dataSent_;
      bytesSent_ += pkt->getByteLength();
      transmit(pkt);
      break;
  }
}

void IoTDevice::finish() {
  recordScalar("authAttempts", authAttempts_);
  recordScalar("sessionsCompleted", sessionsCompleted_);
  recordScalar("authTimeouts", timeouts_);
  recordScalar("verifyFailures", verifyFailures_);
  recordScalar("rogueGatewayRejects", rogueGatewayRejects_);
  recordScalar("dataSent", dataSent_);
  recordScalar("bytesSent", bytesSent_);
  recordScalar("credentialsObtained", credentialsObtained_);
  recordScalar("credentialReuses", credentialReuses_);
  recordScalar("cachedPresentations", cachedPresentations_);
  recordScalar("maxUsesPerCredential", maxUsesPerCredential_);
  double t = simTime().dbl();
  recordScalar("cpuUtilization", t > 0 ? busyTime_ / t : 0);
}