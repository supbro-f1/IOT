#!/usr/bin/env bash
# Build and run the Smart Home IoT simulation scenarios.
#
# Usage:  OMNETPP_ROOT=~/tools/omnetpp-6.5.0 ./run_all.sh [build|attacks|rogue|dos|scale|rsa|all|demo]
#   demo     opens the graphical simulator (Qtenv) on the Demo scenario
# On Windows, use run_all.ps1 instead (OMNeT++ MinGW shell).
#
# Unlike CL-CPPA there is no external crypto library to link: the
# simulation models cryptography as CPU service times (see Common.h),
# so the build needs only OMNeT++ itself.
set -euo pipefail
cd "$(dirname "$0")"
OMNETPP_ROOT=${OMNETPP_ROOT:-$HOME/tools/omnetpp-6.5.0}
set +u
source "$OMNETPP_ROOT/setenv" -q
set -u

build() {
  opp_makemake -f -o iot_sim -O out >/dev/null
  make MODE=release -j"$(nproc)" >/dev/null
}

run_config() {
  opp_runall -j"$(nproc)" ./iot_sim -u Cmdenv -c "$1" omnetpp.ini >/dev/null
}

case "${1:-all}" in
  build) build ;;
  demo) build; ./iot_sim -u Qtenv -c Demo omnetpp.ini ;;
  attacks) build; run_config Attacks ;;
  rogue) build; run_config RogueGateway ;;
  dos) build; run_config DoS ;;
  scale) build; run_config Scale; run_config CacheCompare ;;
  rsa) build; run_config RsaCompare ;;
  slow) build; run_config SlowDevices ;;
  all)
    build
    rm -f results/*.sca results/*.vec results/*.vci
    for c in Attacks Scale CacheCompare RsaCompare RogueGateway DoS; do echo "running $c"; run_config "$c"; done
    py=${PYTHON:-python3}
    [ -x "$OMNETPP_ROOT/.venv/bin/python" ] && py=${PYTHON:-$OMNETPP_ROOT/.venv/bin/python}
    "$py" analyze_sim.py results ../results/simulation
    ;;
  *) echo "usage: $0 [build|attacks|rogue|dos|scale|rsa|slow|all|demo]" >&2; exit 2 ;;
esac