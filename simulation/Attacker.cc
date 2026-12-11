// Attacker modules (README.md 3.4 / 7.1 / 10.5), adapted from the
// CL-CPPA attacker roles to the gateway-star IoT topology. Only roles
// that map onto the IoT attacker model are kept:
//   forger     - answers a gateway challenge with an invented pseudonym
//                and no TA credential / device key (impersonation).
//                The gateway must reject it as badCredential.
//   replayer   - re-sends an overheard M2 later, unchanged. The pending
//                challenge is already consumed, so: replay.
//   modifier   - alters an overheard AES-GCM data packet after encryption.
//                The gateway's AES-GCM tag check must reject it: badTag.
//   rogueGateway - answers a device REQ with a forged M1 challenge; the
//                  device must reject it because the gateway signature is invalid.
// Deliberately NOT copied: sybil (VANET/epoch-specific; the IoT model has
// no per-epoch pseudonym cap) and the "misbehaving vehicle" role, which
// is an insider device here and lives in IoTDevice instead.
// Captured packets are the attacker's ground-truth copies; receivers
// never see the truth label.
#include <deque>

#include "Common.h"
#include "Medium.h"

class Attacker : public cSimpleModule, public RadioNode {
 public:
  double posX() const override { return x_; }
  double posY() const override { return y_; }
  ~Attacker() override;

 protected:
  int numInitStages() const override { return 2; }
  void initialize(int stage) override;
  void handleMessage(cMessage* msg) override;
  void finish() override;

 private:
  void transmit(AuthPkt* pkt) { medium_->transmit(this, this, pkt); }

  std::string role_;
  Medium* medium_ = nullptr;
  int gatewayId_ = -1;
  int rsaBits_ = 3072;
  double x_ = 19, y_ = 14;
  simtime_t replayMin_, replayMax_, tamperDelay_;
  double captureProb_ = 1.0;

  std::deque<AuthPkt*> captured_;
  cMessage* attackTimer_ = nullptr;
  long forged_ = 0, replayed_ = 0, tampered_ = 0;
  long rogueGatewayChallengesSent_ = 0;
  long floodRequestsSent_ = 0;
  long forgedCounter_ = 0;

  void scheduleNext(simtime_t delay) {
    if (!attackTimer_->isScheduled()) scheduleAt(simTime() + delay, attackTimer_);
  }
};

Define_Module(Attacker);

Attacker::~Attacker() {
  if (attackTimer_) cancelAndDelete(attackTimer_);
  for (auto* p : captured_) delete p;
}

void Attacker::initialize(int stage) {
  if (stage == 0) {
    role_ = par("role").stdstringValue();
    rsaBits_ = par("rsaKeyBits");
    replayMin_ = par("replayDelayMin");
    replayMax_ = par("replayDelayMax");
    tamperDelay_ = par("tamperDelay");
    captureProb_ = par("captureProb").doubleValue();
    medium_ = check_and_cast<Medium*>(getModuleByPath("^.medium"));
    gatewayId_ = getModuleByPath("^.gateway")->getId();
    attackTimer_ = new cMessage("attack");
    return;
  }
  double houseW = medium_->par("houseWidth").doubleValue();
  double houseH = medium_->par("houseHeight").doubleValue();
  // Attackers sit at the far corner of the house, in range of everything.
  x_ = houseW - 1;
  y_ = houseH - 1 - 2 * getIndex();
  medium_->registerNode(this, this, true);
  if (role_ == "flooder") scheduleAt(simTime() + 0.001, attackTimer_);
  if (hasGUI()) {
    double s = getParentModule()->par("displayScale").doubleValue();
    getDisplayString().setTagArg("p", 0, x_ * s);
    getDisplayString().setTagArg("p", 1, y_ * s);
    getDisplayString().setTagArg("i", 1, "red");
  }
}

void Attacker::handleMessage(cMessage* msg) {
  if (msg == attackTimer_) {
    if (role_ == "flooder") {
      auto* req = new AuthPkt("REQ-flood");
      req->kind = MK_REQ;
      req->destModule = gatewayId_;
      req->originModule = getId();
      req->truth = T_FORGED;
      req->setByteLength(32);
      transmit(req);
      ++floodRequestsSent_;
      scheduleAt(simTime() + 0.001, attackTimer_);
      return;
    }
    if (!captured_.empty()) {
      AuthPkt* pkt = captured_.front();
      captured_.pop_front();
      transmit(pkt);
    }
    if (!captured_.empty()) {
      // Stagger replays/tampering rather than firing them all at once.
      simtime_t d = (role_ == "replayer")
                        ? uniform(replayMin_.dbl(), replayMax_.dbl())
                        : tamperDelay_ + uniform(0, 0.05);
      scheduleAt(simTime() + d, attackTimer_);
    }
    return;
  }

  auto* pkt = check_and_cast<AuthPkt*>(msg);
  if (role_ == "rogueGateway" && pkt->kind == MK_REQ) {
    auto* fake = new AuthPkt("M1-rogue-gateway");
    fake->kind = MK_M1;
    fake->destModule = pkt->originModule;
    fake->originModule = getId();
    fake->sessionId = -1000000 - forgedCounter_++;
    fake->nonceGw = random128Hex(this);
    fake->sigValid = false;
    fake->truth = T_ROGUE_GATEWAY;
    fake->setByteLength(m1Bytes(rsaBits_));
    ++rogueGatewayChallengesSent_;
    captured_.push_back(fake);
    // Respond before the legitimate gateway finishes its modelled RSA
    // signing operation, so this scenario reliably exercises rejection.
    scheduleNext(uniform(0.0001, 0.0005));
  } else if (role_ == "forger" && pkt->kind == MK_M1) {
    // Impersonate the challenged device with invented credentials.
    auto* fake = new AuthPkt("M2-forged");
    fake->kind = MK_M2;
    fake->destModule = gatewayId_;
    fake->originModule = getId();
    fake->sessionId = pkt->sessionId;
    fake->nonceGw = pkt->nonceGw;
    fake->nonceDev = random128Hex(this);
    fake->pseudonym = random128Hex(this);
    fake->credValid = false;  // no TA signature behind this pseudonym
    fake->sigValid = false;   // and no device private key
    fake->truth = T_FORGED;
    fake->expiry = simTime() + 30;
    fake->setByteLength(m2FullBytes(rsaBits_));
    ++forged_;
    // Small delay so the forgery is a response to the challenge, not a race
    // the simulation resolves by module order.
    captured_.push_back(fake);
    scheduleNext(uniform(0.001, 0.005));
  } else if (role_ == "replayer" && (pkt->kind == MK_M2 || pkt->kind == MK_DATA) && pkt->truth == T_HONEST) {
    if (uniform(0, 1) > captureProb_) { delete pkt; return; }
    auto* copy = pkt->dup();
    copy->truth = T_REPLAYED;  // statistics label only
    ++replayed_;
    captured_.push_back(copy);
    scheduleNext(uniform(replayMin_.dbl(), replayMax_.dbl()));
  } else if (role_ == "modifier" && pkt->kind == MK_DATA && pkt->truth == T_HONEST) {
    if (uniform(0, 1) > captureProb_) { delete pkt; return; }
    auto* copy = pkt->dup();
    copy->truth = T_MODIFIED;
    copy->tagValid = false;    // ciphertext altered after AES-GCM encryption
    copy->sigValid = false;    // signed-record verification would also fail
    copy->tagValue += 1;       // e.g. a changed sensor/command value
    ++tampered_;
    captured_.push_back(copy);
    scheduleNext(tamperDelay_);
  }
  delete pkt;
}

void Attacker::finish() {
  recordScalar("forgedSent", forged_);
  recordScalar("replayedSent", replayed_);
  recordScalar("tamperedSent", tampered_);
  recordScalar("rogueGatewayChallengesSent", rogueGatewayChallengesSent_);
  recordScalar("floodRequestsSent", floodRequestsSent_);
}