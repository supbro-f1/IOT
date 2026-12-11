// Smart Home IoT authentication network (README.md 3, 10.7):
// IoT devices and the home gateway on a broadcast wireless medium inside
// one house, attackers overhearing the same medium, and the Trusted
// Authority on a wired backhaul to the gateway only. The TA never sees
// radio traffic and is not contacted per session - exactly as in the
// protocol. Adapted from CL-CPPA's Highway network structure.

simple Medium
{
    parameters:
        double range @unit(m) = default(30m);        // covers the whole house
        double houseWidth @unit(m) = default(20m);
        double houseHeight @unit(m) = default(15m);
        double bitrate @unit(bps) = default(6Mbps);
        double lossBase = default(0.001);            // loss at 0 m
        double lossEdge = default(0.01);             // extra loss at full range
        @display("i=device/antenna;p=60,-60");
}

simple TrustedAuthority
{
    parameters:
        double credentialValidity @unit(s) = default(30s);
        double traceDelay @unit(s) = default(1s);    // report -> trace + revoke
        double backhaulDelay @unit(s) = default(10ms);
        @signal[reportToRevoke](type=simtime_t);
        @statistic[reportToRevoke](record=max,vector);
        @display("i=device/server;p=150,-90");
}

simple HomeGateway
{
    parameters:
        int rsaKeyBits = default(3072);
        double cpuSlowdown = default(1);             // 1 = desktop-class CPU
        bool enableCredentialCache = default(true);
        string credentialPolicy = default("perSession");  // perSession | shortLived
        double challengeLifetime @unit(s) = default(2s);
        double challengeMinInterval @unit(s) = default(100ms); // per-source REQ throttle
        double sessionLifetime @unit(s) = default(12s); // keep aligned with IoTDevice.sessionDuration
        double revocationInterval @unit(s) = default(5s);
        double plausibleMax = default(100);          // sensor reading range check
        @signal[procDelay](type=simtime_t);
        @signal[queueLength](type=long);
        @statistic[procDelay](record=mean,max);
        @statistic[queueLength](record=timeavg,max,vector);
        @display("i=device/accesspoint");
    gates:
        input radioIn @directIn;
        input backhaulIn @directIn;
}

simple IoTDevice
{
    parameters:
        string role = default("honest");             // honest | misbehaving
        string credentialPolicy = default("perSession");  // perSession | shortLived
        int rsaKeyBits = default(3072);
        double cpuSlowdown = default(8);             // constrained device (assumption)
        double telemetryInterval @unit(s) = default(2s);
        double sessionDuration @unit(s) = default(12s);
        double authTimeout @unit(s) = default(2s);
        double misbehaveAt @unit(s) = default(15s);
        int payloadBytes = default(32);
        int credentialLifetimeSessions = default(5);
        double normalReadingMax = default(80);
        @signal[authDelay](type=simtime_t);
        @signal[queueLength](type=long);
        @statistic[authDelay](record=mean,max,histogram);
        @statistic[queueLength](record=timeavg,max,vector);
        @display("i=block/circle,#2060c0,60;is=vs");
    gates:
        input radioIn @directIn;
}

simple Attacker
{
    parameters:
        string role = default("forger");             // forger | replayer | modifier | rogueGateway | flooder
        int rsaKeyBits = default(3072);
        double replayDelayMin @unit(s) = default(0.5s);
        double replayDelayMax @unit(s) = default(2s);
        double tamperDelay @unit(s) = default(10ms);
        double captureProb = default(1);
        @display("i=block/circle,red,60;is=vs");
    gates:
        input radioIn @directIn;
}

network SmartHome
{
    parameters:
        int numDevices = default(5);
        int numForgers = default(0);
        int numReplayers = default(0);
        int numModifiers = default(0);
        int numRogueGateways = default(0);
        int numFlooders = default(0);
        int numMisbehaving = default(0);
        double displayScale = default(30);           // pixels per metre
        @display("bgb=700,550");
    submodules:
        medium: Medium;
        authority: TrustedAuthority;
        gateway: HomeGateway;
        device[numDevices]: IoTDevice { role = "honest"; }
        misbehaving[numMisbehaving]: IoTDevice { role = "misbehaving"; }
        forger[numForgers]: Attacker { role = "forger"; }
        replayer[numReplayers]: Attacker { role = "replayer"; }
        modifier[numModifiers]: Attacker { role = "modifier"; }
        rogueGateway[numRogueGateways]: Attacker { role = "rogueGateway"; }
        flooder[numFlooders]: Attacker { role = "flooder"; }
}