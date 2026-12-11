#include "Medium.h"

#include <cmath>

Define_Module(Medium);

void Medium::initialize() {
  range_ = par("range").doubleValue();
  houseW_ = par("houseWidth").doubleValue();
  houseH_ = par("houseHeight").doubleValue();
  bitrate_ = par("bitrate").doubleValue();
  lossBase_ = par("lossBase").doubleValue();
  lossEdge_ = par("lossEdge").doubleValue();

  if (hasGUI()) {
    double scale = getParentModule()->par("displayScale").doubleValue();
    auto* house = new cRectangleFigure("house");
    house->setBounds(cFigure::Rectangle(0, 0, houseW_ * scale, houseH_ * scale));
    house->setFilled(true);
    house->setFillColor(cFigure::Color("#e8f0e8"));
    house->setLineColor(cFigure::Color("#90a090"));
    house->setZIndex(-1);
    getParentModule()->getCanvas()->addFigure(house);
  }
}

void Medium::registerNode(cModule* mod, RadioNode* node, bool receives) {
  Enter_Method_Silent();
  nodes_.push_back({mod, node, receives});
}

void Medium::transmit(cModule* from, const RadioNode* fromNode, cPacket* pkt) {
  Enter_Method_Silent();
  take(pkt);
  if (auto* auth = dynamic_cast<AuthPkt*>(pkt)) auth->radioSourceModule = from->getId();
  ++transmissions_;
  bytesOnAir_ += double(pkt->getByteLength());
  const double fx = fromNode->posX(), fy = fromNode->posY();
  const simtime_t txTime = double(pkt->getBitLength()) / bitrate_;
  // Serialize this sender's radio: a packet sent back-to-back behind an
  // earlier one (e.g. M4 behind the much larger M3) cannot overtake it on
  // the air. Without this a tiny packet would arrive before the large
  // packet transmitted just before it.
  simtime_t start = simTime();
  auto itf = txFreeAt_.find(from);
  if (itf != txFreeAt_.end() && itf->second > start) start = itf->second;
  simtime_t txEnd = start + txTime;
  txFreeAt_[from] = txEnd;
  const double prop = 1.0 / 299792458.0;  // negligible at home scale, kept for form
  for (const auto& n : nodes_) {
    if (n.mod == from || !n.receives) continue;
    const double dx = n.node->posX() - fx;
    const double dy = n.node->posY() - fy;
    const double d = std::sqrt(dx * dx + dy * dy);
    if (d > range_) continue;
    const double pLoss = lossBase_ + lossEdge_ * (d / range_) * (d / range_);
    if (uniform(0, 1) < pLoss) {
      ++lost_;
      continue;
    }
    ++delivered_;
    sendDirect(pkt->dup(), (txEnd - simTime()) + d * prop, SIMTIME_ZERO, n.mod, "radioIn");
  }
  delete pkt;
}

void Medium::finish() {
  recordScalar("transmissions", transmissions_);
  recordScalar("deliveries", delivered_);
  recordScalar("radioLosses", lost_);
  recordScalar("bytesOnAir", bytesOnAir_);
}