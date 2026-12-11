// Simplified broadcast radio for a smart home: range-limited, with
// transmission/propagation delay and distance-dependent random loss.
// No MAC contention or collisions (same simplification as the CL-CPPA
// simulation). Every node in range overhears every packet, which is
// what lets the attacker modules capture traffic to replay or modify.
#pragma once

#include <map>

#include "Common.h"

class Medium : public cSimpleModule {
 public:
  void registerNode(cModule* mod, RadioNode* node, bool receives);
  // Broadcasts pkt from `from`; takes ownership of pkt.
  void transmit(cModule* from, const RadioNode* fromNode, cPacket* pkt);

 protected:
  void initialize() override;
  void handleMessage(cMessage*) override { throw cRuntimeError("Medium takes no messages"); }
  void finish() override;

 private:
  struct Node { cModule* mod; RadioNode* node; bool receives; };
  std::vector<Node> nodes_;
  std::map<cModule*, simtime_t> txFreeAt_;  // per-sender radio serialization
  double range_ = 30, houseW_ = 20, houseH_ = 15, bitrate_ = 6e6;
  double lossBase_ = 0.001, lossEdge_ = 0.01;
  long delivered_ = 0, lost_ = 0, transmissions_ = 0;
  double bytesOnAir_ = 0;
};