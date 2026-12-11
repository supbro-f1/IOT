# Project Report: Privacy-Preserving and Traceable Authentication for Smart Home IoT Using a Hybrid Cryptographic System

This report is structured around your professor’s assignment: a real-world authentication scheme, all eight security and privacy requirements, informal security analysis, computational and communication cost calculations, and scientific references.  

**Important design choice\:** This proposal uses one integrated *hybrid cryptographic system*—RSA, AES, SHA-256, and HMAC working together, with ECC as an optional key-agreement alternative. They are not separate projects: each algorithm has a defined role in the same authentication and secure-communication protocol.

The proposed original contribution is a **pseudonym-rotating smart-home authentication design with gateway-side credential caching and authorized identity tracing**\. The design and cost figures below are a proposal to analyze and simulate, not claims that the system has already been implemented or formally proven secure.

## Repository guide — implementation status

The report below is the design and analysis. The repository now also contains a working first implementation of the simulation designed in §10:

| Path | Content |
|---|---|
| `simulation/` | OMNeT++ 6 simulation (`SmartHome.ned`, `IoTDevice`, `HomeGateway`, `TrustedAuthority`, `Attacker`, broadcast `Medium`): the full M1–M4 mutual authentication, per-session vs short-lived pseudonym policies with gateway credential caching, replay/modification/impersonation attackers, and tracing + revocation of a misbehaving device. See `simulation/README.md` for the module map, experiments and limitations. |
| `results/simulation/` | Generated results: `summary.md` tables and charts for the Attacks, Scale (device count × credential policy), CacheCompare and RSA-2048-vs-3072 experiments. |

**Status and honesty note:** the simulation models cryptographic *outcomes and CPU costs* (assumed desktop timings scaled for constrained devices — see `simulation/Common.h` and `simulation/README.md`), it does not yet execute real RSA-PSS/ECDH/AES-GCM code. Byte counts and accept/reject decisions are exact for the modelled protocol; delay/CPU figures are predictions under the stated timing assumptions, to be replaced by benchmark measurements of a real implementation (§10.9). Two refinements found while implementing, both documented in `simulation/README.md`: cached-mode presentations carry a 4-byte cache tag instead of dropping the credential reference entirely (§9.6), and the gateway runs cheap checks (challenge/nonce/revocation/expiry/cache) before any RSA verification (§5.3 order).

## 1\. Introduction

The Internet of Things (IoT) connects physical devices to networks so that they can exchange information and perform actions automatically. A smart home is an IoT environment containing devices such as smart cameras, door locks, lights, motion sensors, thermostats, and appliances.

These devices communicate with a home gateway, which coordinates their access to home services and may connect them to remote applications. Since wireless communication can be observed or manipulated by attackers, smart-home systems require authentication mechanisms that protect both the devices and the users.

A basic password-based approach is not sufficient for every situation. Devices may have limited resources, wireless messages can be intercepted, and a device’s permanent identity may reveal information about the household. Therefore, the authentication system should verify communicating entities without exposing their real identities to unauthorized observers.

This project proposes a hybrid cryptographic authentication system for smart-home IoT networks. It combines RSA digital signatures, Elliptic Curve Diffie–Hellman (ECDH), AES-GCM encryption, and SHA-256 hashing. The system uses temporary pseudonyms to reduce identity exposure and a Trusted Authority to support authorized identity tracing.

The design aims to achieve authentication, integrity, confidentiality, privacy preservation, unlinkability, traceability, and resistance to replay and impersonation attacks.

## 2\. Problem Statement and Motivation

Smart-home devices exchange sensitive information, including device status, occupancy information, access-control commands, and sensor readings.

Without appropriate security, an attacker may\:

- Pretend to be a legitimate smart-home device.
- Modify commands sent to a smart lock or other device.
- Capture and retransmit previously valid messages.
- Monitor network traffic to identify devices or infer user activity.
- Access sensitive information exchanged between devices and the gateway.
- Deny having sent a command or message.

The project addresses these problems by designing a cryptographic authentication protocol that provides security without requiring every device to reveal its permanent identity during every communication session.

### 2.1 Motivation

The main motivation is to provide a balance between security and performance in a smart-home environment.

The proposed system uses\:

- RSA signatures to authenticate entities and support non-repudiation.
- ECDH to establish a fresh shared session key.
- AES-128-GCM to encrypt messages and verify their integrity.
- SHA-256 to generate message digests and support signature processing.
- Temporary pseudonyms to reduce identity exposure.
- A Trusted Authority to issue credentials and perform authorized identity tracing.

Rather than using every cryptographic algorithm for the same purpose, each algorithm has a specific role in the protocol.

## 3\. System Model and Participating Entities

The proposed system contains three main entities and one possible attacker.



### 3.1 Smart Home IoT Device

Examples include smart locks, cameras, lights, and temperature sensors.

Responsibilities\:

- Store its private signing key securely.
- Store a temporary pseudonym and its corresponding credential.
- Authenticate the home gateway.
- Authenticate itself to the gateway.
- Establish a session key.
- Encrypt and authenticate transmitted data.

### 3.2 Home Gateway

The home gateway is the central communication point between smart-home devices and other services.

Responsibilities\:

- Authenticate devices.
- Verify digital signatures.
- Verify credentials issued by the Trusted Authority.
- Establish session keys with devices.
- Encrypt and decrypt communication.
- Maintain a cache of previously validated credentials.
- Reject invalid or replayed authentication messages.

### 3.3 Trusted Authority (TA)

The Trusted Authority is a trusted administrative entity responsible for device registration and identity management.

Responsibilities\:

- Register legitimate devices.
- Generate and issue temporary pseudonymous credentials.
- Sign device credentials.
- Maintain the mapping between pseudonyms and real device identities.
- Revoke compromised credentials.
- Perform authorized identity tracing when required.

The Trusted Authority is not required to participate in every authentication session. This reduces communication overhead.

### 3.4 Attacker

The attacker represents an unauthorized entity that may access or observe the communication network.

The attacker may\:

- Capture network packets.
- Replay previously captured messages.
- Modify messages.
- Attempt to impersonate a legitimate device.
- Attempt to impersonate the gateway.
- Analyze traffic to identify communicating devices.

The attacker is assumed not to possess the private keys of legitimate devices, the gateway, or the Trusted Authority.

## 4\. Security and Privacy Requirements

The proposed scheme addresses the requirements specified in the course project assignment. 

### 4.1 Message Authentication

Message authentication ensures that a message comes from the expected communicating entity.

The system uses RSA-PSS digital signatures. Each entity signs important authentication messages using its private key. The receiver verifies the signature using the sender’s public key.

### 4.2 Privacy Preservation

Privacy preservation prevents unauthorized parties from discovering sensitive information.

The system does not transmit a device's permanent identity during normal authentication. Instead, it uses temporary pseudonyms.

Communication data is encrypted using AES-GCM, preventing unauthorized observers from reading the protected payload.

### 4.3 Traceability

Traceability allows an authorized entity to identify the real device behind a pseudonym when necessary.

The Trusted Authority maintains a protected mapping\:

\[
P_i \longrightarrow ID_i
\]

Where\:

- \(P_i\) is a temporary pseudonym.
- \(ID_i\) is the real device identity.

The mapping is accessible only through an authorized tracing process.

### 4.4 Identity Anonymity

Identity anonymity prevents unauthorized entities from discovering the real identity of a device.

The device presents a temporary pseudonym instead of its permanent identity. The pseudonym does not directly reveal the device's real identity.

### 4.5 Unlinkability

Unlinkability means that an unauthorized observer should not be able to determine whether two authentication sessions belong to the same device.

The device receives a new pseudonym and a corresponding pseudonymous public-key credential for each authentication session.

The device therefore avoids reusing a stable public identity in its authentication messages.

This provides protocol-level unlinkability under the assumption that other identifying information, such as IP addresses and traffic patterns, does not reveal the device.

### 4.6 Resistance to Impersonation Attacks

An attacker cannot successfully impersonate a legitimate device without its private signing key.

The gateway verifies the device's RSA-PSS signature before accepting the authentication request.

Similarly, the device verifies the gateway's signature before trusting the gateway.

### 4.7 Resistance to Message Modification Attacks

RSA-PSS signatures protect authentication messages against unauthorized modification.

AES-GCM provides authenticated encryption for subsequent communication. If an attacker changes the encrypted data or its authentication tag, the receiver rejects the message.

### 4.8 Resistance to Replay Attacks

The protocol uses fresh random nonces in authentication messages.

Each authentication session includes newly generated random values. The receiver checks that the nonce is fresh and has not already been accepted.

An attacker cannot reuse a previously captured authentication message successfully because the expected nonce changes between sessions.

---

## 5\. Proposed Authentication Scheme and Protocol Steps

### 5.1 Overview

The proposed system is a hybrid cryptographic authentication protocol.

It uses the following algorithms\:

| Algorithm | Purpose |
|--------|--------|
| RSA-PSS | Digital signatures and authentication |
| ECDH P-256 | Session key agreement |
| AES-128-GCM | Data encryption and integrity |
| SHA-256 | Hashing and message-digest generation |
| HMAC-SHA-256 | Optional message authentication for components that do not use AES-GCM |

**Important\:** HMAC is not added to every AES-GCM message because AES-GCM already provides authenticated encryption. Adding another MAC to the same packet would introduce unnecessary computational overhead.

RSA-OAEP is considered an alternative for transporting a session key, but it is not used in the main protocol. The main protocol uses ECDH to establish the session key.

### 5.2 Registration Phase

Before communication begins, every device must register with the Trusted Authority.

**Step 1: Device registration**

The device sends its registration information to the Trusted Authority through a protected registration channel.

**Step 2: Key generation**

The device generates an RSA key pair\:

\[
(PK_D, SK_D)
\]

Where\:

- \(PK_D\) is the public key.
- \(SK_D\) is the private key.

The device also generates an ECDH key pair when required for the session.

**Step 3: Pseudonym generation**

The Trusted Authority creates a temporary pseudonym\:

\[
P_D = Random()
\]

**Step 4: Credential generation**

The Trusted Authority creates a credential containing\:

\[
Cred_D = \{P_D, PK_D, Expiry, Serial\}
\]

The Trusted Authority signs the credential\:

\[
\sigma_{TA} = Sign_{SK_{TA}}(H(Cred_D))
\]

The device receives\:

\[
Cred_D,\sigma_{TA}
\]

The Trusted Authority stores the mapping between the pseudonym and the real device identity.

**Step 5: Credential renewal**

A new pseudonym and corresponding credential are issued for each authentication session. The old credential is expired or marked as used according to the policy.

This process allows the device to authenticate without transmitting its permanent identity.

### 5.3 Authentication Phase

The authentication phase consists of four messages.

**Protocol message flow**

**Smart Device (D)**

M1: Gateway challenge

**Home Gateway (GW)**

M2: Device credential, ECDH key, nonce and signature

**Smart Device (D)**

M3: Gateway authentication and ECDH key

**Home Gateway (GW)**

M4: Encrypted confirmation

**Smart Device (D)**

(Mutual authentication completed)

#### Message 1: Gateway challenge

The gateway generates\:

- A random nonce \(N_G\)\.
- An ephemeral ECDH public key \(Q_G\)\.
- A unique session identifier \(SID\)\.

The gateway signs the challenge\:

\[
\sigma_G =
Sign_{SK_G}
\left(
H(N_G \parallel Q_G \parallel SID)
\right)
\]

The gateway sends\:

\[
M_1 = \{N_G,Q_G,SID,\sigma_G\}
\]

The device verifies the gateway signature using the gateway's certified public key.

If the signature is invalid, the device terminates the session.

#### Message 2: Device authentication

The device generates\:

- A fresh nonce \(N_D\)\.
- An ephemeral ECDH public key \(Q_D\)\.
- Its temporary credential \(Cred_D\)\.

It creates the authentication message\:

\[
X_D =
P_D \parallel N_G \parallel N_D
\parallel Q_D \parallel SID
\]

The device signs the message\:

\[
\sigma_D =
Sign_{SK_D}(H(X_D))
\]

The device sends\:

\[
M_2 =
\{Cred_D,\sigma_{TA},N_D,Q_D,\sigma_D\}
\]

The gateway performs the following checks\:

1. Verify the Trusted Authority's credential signature.
2. Check credential expiration and revocation status.
3. Check that the pseudonym has not already been used in an accepted session.
4. Verify the device's RSA-PSS signature.
5. Confirm that the gateway nonce matches the nonce sent in Message 1.

If all checks succeed, the gateway accepts the device's identity as a valid registered device.

#### Message 3: Gateway confirmation

The gateway calculates the ECDH shared secret\:

\[
Z = ECDH(SK_{G,eph},Q_D)
\]

The device calculates the same secret\:

\[
Z = ECDH(SK_{D,eph},Q_G)
\]

Both parties obtain the same shared secret.

They derive the session key\:

\[
K_S = HKDF\text{-}SHA256(Z,SID)
\]

The gateway creates a confirmation message\:

\[
X_G = N_D \parallel N_G \parallel SID
\]

It signs the confirmation\:

\[
\sigma_{G2} = Sign_{SK_G}(H(X_G))
\]

The gateway sends\:

\[
M_3 = \{SID,\sigma_{G2}\}
\]

The device verifies the gateway signature. It also confirms that the received session identifier matches the current session.

#### Message 4: Secure session confirmation

Both parties now possess the same session key \(K_S\)\.

The gateway or device sends a confirmation protected with AES-GCM.

For example\:

\[
(C,T) = AES\text{-}GCM_{Enc}(K_S,IV,Plaintext,AAD)
\]

Where\:

- \(K_S\) is the session key.
- \(IV\) is a unique initialization vector.
- \(Plaintext\) is the confirmation message.
- \(AAD\) is authenticated additional data.
- \(C\) is the ciphertext.
- \(T\) is the authentication tag.

The receiver verifies the authentication tag and decrypts the message.

If verification succeeds, the secure session is established.

### 5.4 Secure Communication Phase

After authentication, the device and gateway exchange protected messages using AES-128-GCM.

For each message\:

\[
(C,T) = AES\text{-}GCM_{Enc}(K_S,IV,M,AAD)
\]

The receiver performs\:

\[
M = AES\text{-}GCM_{Dec}(K_S,IV,C,T,AAD)
\]

If the authentication tag is invalid, the message is rejected.

A unique nonce/IV must be used for every encryption under the same AES-GCM key. Reusing an IV with the same key can seriously compromise security.

### 5.5 Identity Tracing Phase

If a device is suspected of malicious activity, an authorized administrator can request identity tracing.

The administrator provides the pseudonym to the Trusted Authority.

The Trusted Authority checks the authorization request and searches its protected mapping\:

\[
P_D \longrightarrow ID_D
\]

The real device identity is revealed only to the authorized party.

### 5.6 Credential Revocation

If a device is compromised, the Trusted Authority marks its credential as revoked.

The gateway checks the credential status during authentication. A revoked credential is rejected even if its digital signature is valid.

The credential cache must be updated or invalidated when a revocation occurs.

## 6\. Cryptographic Primitives and Mathematical Details

### 6.1 RSA-PSS

RSA is an asymmetric cryptographic algorithm that uses a public key and a private key.

The private key is used to generate digital signatures, while the public key is used to verify them.

The proposed system uses RSA-PSS with SHA-256.

The signing operation is represented as\:

\[
\sigma = Sign_{SK}(H(M))
\]

The verification operation is\:

\[
Verify_{PK}(M,\sigma)
\]

The verification result is either valid or invalid.

RSA-PSS is used for authentication because a valid signature demonstrates that the message was signed using the corresponding private key.

The main design uses separate RSA key pairs for the device, gateway, and Trusted Authority.

**Key-size assumption\:** RSA-3072 is the recommended target in this proposal for approximately 128-bit classical security strength. RSA-2048 may be included as a lower-cost experimental comparison, but it provides approximately 112-bit strength according to NIST guidance. \[1\]\[2\] [nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-57pt1r4.pdf#page=71)[nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf#page=67)[nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf#page=10)

### 6.2 ECDH

Elliptic Curve Diffie–Hellman is used to establish a shared secret between two entities.

The device generates\:

\[
(d_D,Q_D)
\]

The gateway generates\:

\[
(d_G,Q_G)
\]

The shared secret is\:

\[
Z = d_DQ_G = d_GQ_D
\]

Both parties obtain the same shared secret without transmitting their private keys.

The shared secret is passed through a key-derivation function to generate the AES session key.

ECDH is used because it provides a way to establish session keys without sending the session key directly over the network.

The proposed implementation uses the NIST P-256 curve. \[2\]\[3\] [nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-57pt3r1.pdf#page=21)[nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf#page=67)

### 6.3 AES-128-GCM

AES is a symmetric encryption algorithm. The same secret key is used for encryption and decryption.

The proposed system uses AES-128-GCM.

AES-GCM provides\:

- Confidentiality.
- Message integrity.
- Data-origin authentication for parties sharing the key.

The encryption operation is\:

\[
(C,T) = Enc(K,IV,M,AAD)
\]

The decryption operation is\:

\[
M = Dec(K,IV,C,T,AAD)
\]

If the authentication tag is invalid, decryption fails.

AES-GCM is suitable for the secure communication phase because it combines encryption and authentication in one operation. \[4\] [learn.microsoft.com](https://learn.microsoft.com/en-us/security/engineering/Cryptographic-Recommendations)

### 6.4 SHA-256

SHA-256 is a cryptographic hash function that generates a 256-bit digest.

\[
H = SHA256(M)
\]

It is used to create message digests before digital-signature processing and to support key derivation.

A hash function does not encrypt information. It produces a fixed-size digest used for integrity-related cryptographic operations.

### 6.5 HMAC-SHA-256

HMAC uses a secret key and a cryptographic hash function to produce a message authentication code.

\[
HMAC(K,M)
\]

HMAC can be used for messages that need authentication but are not already protected by AES-GCM.

However, the main protocol does not apply HMAC separately to every AES-GCM packet because doing so would duplicate the authentication function.

### 6.6 RSA-OAEP

RSA-OAEP is an RSA encryption padding scheme.

It can be used in an alternative key-transport design in which the device generates a random AES key and encrypts it using the gateway's RSA public key\:

\[
C = RSA\text{-}OAEP_{Enc}(PK_G,K_S)
\]

The gateway decrypts it using its private key.

This is an alternative to ECDH, not an additional required operation in the main protocol. RSA-based key transport does not provide the same forward-secrecy property as ephemeral ECDH.

RSA-PSS and RSA-OAEP have distinct purposes: RSA-PSS is used for signatures, while RSA-OAEP is used for encryption/key transport. \[5\] [nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf#page=10)[nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf#page=27)

---

## 7\. Informal Security Analysis

### 7.1 Attacker Capabilities

The attacker is assumed to be capable of\:

- Listening to wireless communication.
- Capturing transmitted messages.
- Replaying old messages.
- Modifying transmitted messages.
- Sending fabricated messages.
- Attempting to impersonate a legitimate device or gateway.
- Observing communication patterns.

The attacker is assumed not to have\:

- The private signing keys of legitimate entities.
- The Trusted Authority's private key.
- Access to the protected pseudonym-to-identity database.
- The ability to break the underlying cryptographic algorithms.

### 7.2 Security Assumptions

The security of the scheme depends on the following assumptions\:

1. RSA private keys are securely generated and stored.
2. The Trusted Authority is trusted and protects its private key.
3. ECDH uses secure ephemeral private values.
4. AES-GCM keys are generated securely.
5. AES-GCM initialization vectors are never reused with the same key.
6. SHA-256 and the selected cryptographic algorithms are implemented correctly.
7. Random nonces are unpredictable.
8. Credential issuance and revocation are performed through a protected administrative process.

### 7.3 Security Analysis Table

| Security requirement | Proposed protection | Explanation |
|--------|--------|--------|
| Message authentication | RSA-PSS | Signatures verify the sender's identity |
| Privacy preservation | Pseudonyms and AES-GCM | Protects identity exposure and message contents |
| Traceability | Trusted Authority mapping | Allows authorized identity recovery |
| Identity anonymity | Temporary credentials | Permanent identity is not sent during normal authentication |
| Unlinkability | New pseudonym and key per session | Reduces correlation through stable identifiers |
| Impersonation resistance | RSA-PSS verification | Attacker needs the private signing key |
| Message modification resistance | RSA-PSS and AES-GCM | Altered messages fail verification |
| Replay resistance | Nonces, session IDs and freshness checks | Old authentication messages are rejected |

### 7.4 Resistance to Replay Attacks

Each authentication session uses fresh nonces and a unique session identifier.

The gateway checks whether the received nonce corresponds to its current challenge.

A previously captured message contains an old nonce and session identifier, so it cannot be used to complete a new session.

The gateway also records recently accepted session identifiers and used credentials according to the credential policy.

### 7.5 Resistance to Impersonation Attacks

The attacker cannot generate a valid RSA-PSS signature without the corresponding private key.

The gateway verifies the device signature before accepting authentication.

The device also verifies the gateway's signature before accepting the gateway.

This provides mutual authentication.

### 7.6 Resistance to Message Modification

Authentication messages are digitally signed.

A change to the signed message changes its digest and causes signature verification to fail.

After authentication, AES-GCM detects changes to encrypted messages through its authentication tag.

### 7.7 Privacy and Unlinkability Limitations

Temporary pseudonyms reduce identity exposure, but they do not guarantee complete anonymity at the network level.

An attacker may still correlate sessions using\:

- Device IP addresses.
- MAC addresses.
- Communication timing.
- Packet sizes.
- Repeated traffic patterns.
- Physical-layer characteristics.

Therefore, the system should use network-level privacy mechanisms where possible, such as MAC-address randomization and traffic-pattern reduction.

### 7.8 Non-Repudiation

RSA-PSS signatures provide evidence that a message was signed using a particular private key.

This supports non-repudiation when the signing key is securely controlled and the public key is reliably associated with the registered device.

AES-GCM and HMAC alone do not provide non-repudiation because the communicating parties share the same secret key.

However, a signature alone does not establish legal non-repudiation automatically. Secure key storage, reliable credential issuance, audit logs, and protection against key compromise are also required. \[6\] [w3.org](https://www.w3.org/TR/security-guidelines-cryptography/)[nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf#page=10)

### 7.9 Remaining Limitations

The proposed system has several limitations\:

- RSA signature generation and verification may be expensive for constrained IoT devices.
- ECDH introduces additional computation during session establishment.
- The Trusted Authority is a central trust point.
- Pseudonym rotation requires credential issuance and management.
- Traffic analysis may still reveal communication relationships.
- Compromise of a device's private key may allow an attacker to impersonate that device until revocation is effective.
- The design requires secure key storage and correct cryptographic implementation.

These limitations should be considered during implementation and performance evaluation.

## 8\. Computational Cost Analysis

The computational cost analysis identifies the cryptographic operations required during one complete authentication session.

The values below are operation counts, not measured execution times. Actual execution times will depend on the device hardware, cryptographic library, key size, and implementation.

### 8.1 Operations Performed by Each Entity

**Smart device**

| Operation | Number |
|--------|--------|
| Verify gateway RSA-PSS signature | 2 |
| Generate RSA-PSS signature | 1 |
| Generate ECDH ephemeral key pair | 1 |
| Calculate ECDH shared secret | 1 |
| Derive session key using HKDF-SHA-256 | 1 |
| AES-GCM encryption | 1 |

**Home gateway**

| Operation | Number |
|--------|--------|
| Generate RSA-PSS signatures | 2 |
| Verify device RSA-PSS signature | 1 |
| Verify Trusted Authority credential signature | 1 |
| Generate ECDH ephemeral key pair | 1 |
| Calculate ECDH shared secret | 1 |
| Derive session key using HKDF-SHA-256 | 1 |
| AES-GCM decryption | 1 |

**Trusted Authority**

During registration and credential renewal\:

| Operation | Number |
|--------|--------|
| Generate or manage device credentials | 1 credential issuance |
| Generate RSA-PSS credential signature | 1 |
| Store pseudonym-to-identity mapping | 1 database operation |

The Trusted Authority is not contacted during every normal authentication session.

### 8.2 Total Computational Cost

For one authentication session, excluding initial registration\:

| Cryptographic operation | Total |
|--------|--------|
| RSA-PSS signature generation | 3 |
| RSA-PSS signature verification | 3 |
| ECDH key-pair generation | 2 |
| ECDH shared-secret calculation | 2 |
| HKDF-SHA-256 | 2 |
| AES-GCM encryption | 1 |
| AES-GCM decryption | 1 |

The three signature generations are\:

1. Gateway signs its initial challenge.
2. Device signs its authentication response.
3. Gateway signs its confirmation.

The three signature verifications are\:

1. Device verifies the initial gateway challenge.
2. Gateway verifies the Trusted Authority credential.
3. Gateway verifies the device authentication response.
4. Device verifies the gateway confirmation.

**Correction to the total\:** There are **four** signature verifications when the credential signature is checked in every session. If the gateway has already validated and safely cached a still-valid credential, the credential verification can be omitted from subsequent sessions. The total then becomes three signature verifications.

The baseline per-session count is therefore\:

- 3 RSA-PSS signature generations.
- 4 RSA-PSS signature verifications.
- 2 ECDH key-pair generations.
- 2 ECDH shared-secret calculations.
- 2 key derivations.
- 1 AES-GCM encryption.
- 1 AES-GCM decryption.

### 8.3 Computational Cost Optimization

The proposed system uses several optimizations\:

1. The Trusted Authority is not contacted during every authentication session.
2. The gateway can cache validated credentials until their expiration or revocation.
3. AES-GCM handles both encryption and message authentication, avoiding a separate HMAC on the same data.
4. ECDH establishes a shared session key that can protect multiple data messages, rather than performing a public-key operation for every packet.
5. Credential expiration and revocation checks prevent unnecessary acceptance of invalid devices.

The project can compare RSA-2048 and RSA-3072 to study the effect of key size on authentication delay and processing cost.

## 9\. Communication Cost Analysis

This section estimates the communication overhead of one authentication session.

The calculation uses the following assumptions\:

| Field | Size |
|--------|--------|
| Nonce | 16 bytes |
| Session ID | 16 bytes |
| Pseudonym | 16 bytes |
| ECDH P-256 public key, uncompressed | 65 bytes |
| RSA-3072 signature | 384 bytes |
| RSA-3072 public key | 384 bytes |
| Expiration timestamp | 8 bytes |
| Credential serial number | 16 bytes |
| AES-GCM IV | 12 bytes |
| AES-GCM authentication tag | 16 bytes |
| Confirmation plaintext | 16 bytes |

These are illustrative application-layer sizes. They exclude IP, TCP/UDP, MAC, routing, and other network headers.

### 9.1 Message 1: Gateway Challenge

\[
M_1 = N_G + Q_G + SID + \sigma_G
\]

\[
M_1 = 16 + 65 + 16 + 384
\]

\[
\boxed{M_1 = 481\ bytes}
\]

### 9.2 Message 2: Device Authentication

The credential contains\:

\[
Cred_D = P_D + PK_D + Expiry + Serial
\]

\[
Cred_D = 16 + 384 + 8 + 16
\]

\[
Cred_D = 424\ bytes
\]

The Trusted Authority signature adds 384 bytes\:

\[
Cred_D + \sigma_{TA} = 424 + 384 = 808
\]

The device authentication message also contains its nonce, ECDH public key, and RSA signature\:

\[
M_2 = 808 + 16 + 65 + 384
\]

\[
\boxed{M_2 = 1273\ bytes}
\]

### 9.3 Message 3: Gateway Confirmation

\[
M_3 = SID + \sigma_{G2}
\]

\[
M_3 = 16 + 384
\]

\[
\boxed{M_3 = 400\ bytes}
\]

### 9.4 Message 4: Secure Confirmation

The confirmation contains\:

- 16 bytes of encrypted confirmation data.
- 12 bytes of IV.
- 16 bytes of authentication tag.

\[
M_4 = 16 + 12 + 16
\]

\[
\boxed{M_4 = 44\ bytes}
\]

### 9.5 Total Communication Cost

\[
C_{total} = M_1 + M_2 + M_3 + M_4
\]

\[
C_{total} = 481 + 1273 + 400 + 44
\]

\[
\boxed{C_{total} = 2198\ bytes}
\]

In bits\:

\[
2198 \times 8 = 17584\ bits
\]

(Estimated total: 2,198 bytes)

This estimate represents the four application-layer messages for one complete session, assuming the device presents a credential containing an RSA-3072 public key and a Trusted Authority signature.

### 9.6 Effect of Credential Caching

If the gateway has already validated a credential and the protocol permits its reuse, the credential and its Trusted Authority signature do not need to be transmitted again.

The reduction is\:

\[
808\ bytes
\]

The resulting communication cost is\:

\[
2198 - 808 = 1390\ bytes
\]

However, this optimization means the same pseudonym and public key may be reused across multiple sessions during the credential's validity period. This weakens unlinkability during that period.

Therefore, the project should compare two modes\:

- **Mode A — Stronger unlinkability\:** New pseudonym and credential for every session; estimated 2,198 bytes.
- **Mode B — Lower communication cost\:** Reuse a short-lived credential; estimated 1,390 bytes per subsequent session, but sessions using the same credential can be linked.

This comparison is part of the proposed contribution: evaluating the trade-off between privacy and communication overhead.

---

## 10\. OMNeT++ Simulation Design

OMNeT++ will be used to simulate the communication behavior and performance of the proposed authentication scheme.

The simulation will model smart-home devices, a gateway, a Trusted Authority, and attackers.

The actual cryptographic algorithms should be implemented using a cryptographic library such as OpenSSL in the C++ modules. OMNeT++ will manage the simulation events and network communication.

### 10.1 Main Simulation Modules

**IoTDevice**

Creates authentication requests, signs messages, performs ECDH and AES-GCM operations

**HomeGateway**

Verifies credentials and signatures, establishes sessions, forwards protected messages

**TrustedAuthority**

Registers devices, issues credentials, manages pseudonyms and revocation

---

**Attacker**

Attempts replay, impersonation and message modification

**NetworkMonitor**

Measures delay, communication overhead, successful authentication and rejected attacks

### 10.2 IoTDevice Module

The IoTDevice module represents a smart-home device.

It should\:

- Generate authentication messages.
- Generate nonces.
- Generate ECDH ephemeral keys.
- Create RSA-PSS signatures.
- Verify gateway signatures.
- Derive session keys.
- Encrypt and decrypt data using AES-GCM.
- Record authentication completion time.

### 10.3 HomeGateway Module

The HomeGateway module represents the smart-home gateway.

It should\:

- Receive device authentication requests.
- Verify Trusted Authority credentials.
- Verify RSA-PSS signatures.
- Check nonce freshness.
- Establish ECDH shared secrets.
- Derive session keys.
- Process encrypted data.
- Reject invalid authentication attempts.

### 10.4 TrustedAuthority Module

The TrustedAuthority module should\:

- Register devices.
- Generate pseudonyms.
- Issue signed credentials.
- Store identity mappings.
- Process credential revocation.
- Support authorized identity tracing.

### 10.5 Attacker Module

The attacker module will simulate unauthorized network activity.

It will support\:

- Replay attacks.
- Message modification attacks.
- Impersonation attempts.
- Invalid credential attempts.

### 10.6 NetworkMonitor Module

The NetworkMonitor module collects performance data.

It should record\:

- Authentication delay.
- Total bytes transmitted.
- Number of successful authentications.
- Number of rejected authentication attempts.
- Number of successful replay attempts.
- Number of successful impersonation attempts.
- Cryptographic operation counts.
- Average gateway processing time.

### 10.7 Suggested OMNeT++ Project Structure

```
SmartHomeCrypto/
│
├── src/
│   ├── IoTDevice.cc
│   ├── IoTDevice.h
│   ├── HomeGateway.cc
│   ├── HomeGateway.h
│   ├── TrustedAuthority.cc
│   ├── TrustedAuthority.h
│   ├── Attacker.cc
│   ├── Attacker.h
│   ├── NetworkMonitor.cc
│   └── NetworkMonitor.h
│
├── simulations/
│   ├── omnetpp.ini
│   └── SmartHome.ned
│
├── messages/
│   └── CryptoMessage.msg
│
└── README.md
```



### 10.8 Simulation Configuration

The simulation can start with\:

- 5 smart-home devices.
- 1 home gateway.
- 1 Trusted Authority.
- 1 attacker.
- 1 network monitor.

The number of smart-home devices can then be increased to evaluate scalability.

A sample initial configuration\:

```
[General]
network = SmartHome

sim-time-limit = 100s

*.numDevices = 5

*.device[*].sendInterval = 5s

*.gateway.enableCredentialCache = true

*.attacker.enabled = true

*.monitor.enabled = true
```



This is an illustrative configuration. The actual parameter names must match the NED module definitions created in the project.

### 10.9 Cryptographic Implementation

OMNeT++ itself handles simulation and event scheduling. It does not automatically provide the full RSA, ECDH, or AES-GCM protocol implementation.

The C++ modules should call a cryptographic library such as OpenSSL to perform the real cryptographic operations.

The implementation should use\:

- RSA-PSS with SHA-256.
- ECDH using P-256.
- HKDF with SHA-256.
- AES-128-GCM.
- Secure random-number generation.

For the first working version, the group can implement the message flow and record message sizes before adding all cryptographic operations. After the network model works, the real cryptographic operations can be integrated and measured.

### 10.10 Performance Experiments

The group should conduct the following experiments.

| Experiment | Purpose | Expected measurement |
|--------|--------|--------|
| Different numbers of devices | Evaluate scalability | Authentication delay |
| RSA-2048 vs RSA-3072 | Evaluate key-size overhead | Signing and verification time |
| Credential caching enabled/disabled | Evaluate caching benefit | Delay and transmitted bytes |
| Replay attack enabled | Test replay protection | Number of rejected replay messages |
| Message modification enabled | Test message integrity | Number of detected modifications |
| Impersonation enabled | Test authentication security | Number of rejected impersonation attempts |
| Different message rates | Evaluate network load | Packet delivery and delay |

### 10.11 Performance Metrics

The following metrics will be collected.

**1\. Authentication delay**

\[
T_{auth} = T_{completion} - T_{start}
\]

This measures the time required to complete authentication.

**2\. Communication overhead**

\[
C_{total} = \sum_{i=1}^{n} Size(M_i)
\]

This measures the total number of bytes exchanged during authentication.

**3\. Authentication success rate**

\[
SuccessRate =
\frac{SuccessfulSessions}{TotalAttempts}
\times 100
\]

**4\. Attack rejection rate**

\[
RejectionRate =
\frac{RejectedAttackAttempts}{TotalAttackAttempts}
\times 100
\]

**5\. Average cryptographic processing time**

\[
T_{crypto} =
T_{sign} + T_{verify} + T_{ECDH} + T_{AES}
\]

This metric should be collected separately from network transmission delay.

### 10.12 Expected Results

The following are hypotheses to test, not measured results\:

- RSA-3072 is expected to require more processing time and larger signatures than RSA-2048.
- AES-GCM should provide efficient protection for repeated data communication after session establishment.
- ECDH should avoid sending an encrypted session key and provide forward secrecy when correctly implemented with fresh ephemeral keys.
- Credential caching should reduce repeated credential-verification cost.
- Credential reuse may reduce communication overhead but weaken unlinkability during the credential's validity period.
- Replay and modification attempts should be rejected when freshness and cryptographic verification are implemented correctly.

The final report should replace these expectations with actual simulation results, tables, and graphs.

---

## 11\. Original Contribution

The proposed contribution is a **Privacy-Aware Smart Home Authentication Scheme with Configurable Pseudonym Rotation and Credential Caching**\.

The project does not claim to invent RSA, AES, or ECDH. Its contribution is the design and evaluation of how these established algorithms work together in a smart-home authentication protocol.

The proposed contribution has three main elements.

### 11.1 Configurable Pseudonym Rotation

The system supports two credential policies\:

- Session-based pseudonyms: a new pseudonym and credential are used for every session.
- Short-lived pseudonyms: a credential is reused for multiple sessions within a limited validity period.

This allows the group to study the trade-off between unlinkability and communication overhead.

### 11.2 Gateway Credential Caching

The gateway can cache previously validated credentials to reduce repeated verification operations.

The cache must support expiration and revocation. A revoked credential must not remain usable merely because it was previously validated.

### 11.3 Privacy and Performance Comparison

The project compares the two credential policies using\:

- Authentication delay.
- Communication overhead.
- Credential verification cost.
- Unlinkability limitations.
- Authentication success rate.

This gives the project a measurable contribution rather than simply combining cryptographic algorithms.

## 12\. Conclusion and Future Improvements

This project proposed a hybrid cryptographic authentication system for smart-home IoT networks.

The proposed system combines RSA-PSS digital signatures, ECDH key agreement, AES-128-GCM encryption, and SHA-256 hashing. Temporary pseudonyms are used to protect device identities, while the Trusted Authority maintains an authorized identity-tracing mechanism.

The protocol provides mutual authentication, message integrity, confidentiality, replay protection, and support for non-repudiation. Its privacy design reduces identity exposure and attempts to prevent observers from linking separate authentication sessions.

The communication cost was estimated at 2,198 bytes for one complete authentication session under the stated assumptions. The computational analysis identified the RSA, ECDH, HKDF, and AES-GCM operations performed by the participating entities.

OMNeT++ will be used to evaluate the protocol under different network conditions and attack scenarios. The simulation will measure authentication delay, communication overhead, success rates, and attack rejection.

Future improvements may include\:

- Testing lightweight ECC-based digital signatures as an alternative to RSA.
- Adding stronger traffic-analysis protection.
- Implementing secure hardware-based key storage.
- Improving credential revocation.
- Evaluating the protocol on real constrained IoT hardware.
- Investigating post-quantum cryptographic alternatives.

---

## 13\. References

The following references provide standards and related research for the proposed design. The standards support the cryptographic mechanisms, while the research papers provide context for privacy-preserving smart-home authentication.

1\. **National Institute of Standards and Technology (NIST).** \(2023). *Digital Signature Standard (DSS).* FIPS PUB 186-5.
[https\://doi.org/10.6028/NIST.FIPS.186-5](https://doi.org/10.6028/NIST.FIPS.186-5) [nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf#page=10)[nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf#page=27)


2\. **National Institute of Standards and Technology (NIST).** \(2020). *Recommendation for Key Management: Part 1 – General.* SP 800-57 Part 1 Revision 5.
[https\://doi.org/10.6028/NIST.SP.800-57pt1r5](https://doi.org/10.6028/NIST.SP.800-57pt1r5) [nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-57pt1r4.pdf#page=71)[nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf#page=67)


3\. **National Institute of Standards and Technology (NIST).** \(2019). *Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography.* SP 800-56A Revision 3.
[https\://doi.org/10.6028/NIST.SP.800-56Ar3](https://doi.org/10.6028/NIST.SP.800-56Ar3)

4\. **Dworkin, M.** \(2007). *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC.* NIST SP 800-38D.
[https\://doi.org/10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D) [csrc.nist.gov](https://csrc.nist.gov/pubs/sp/800/38/d/final)[nist.gov](https://www.nist.gov/publications/recommendation-block-cipher-modes-operation-galoiscounter-mode-gcm-and-gmac?pub_id=51288)


5\. **Moriarty, K., Kaliski, B., Jonsson, J., &amp; Rusch, A.** \(2016). *PKCS \#1: RSA Cryptography Specifications Version 2.2.* RFC 8017. Internet Engineering Task Force.
[https\://www\.rfc-editor.org/rfc/rfc8017](https://www.rfc-editor.org/rfc/rfc8017)

6\. **Krawczyk, H., &amp; Eronen, P.** \(2010). *HMAC-based Extract-and-Expand Key Derivation Function (HKDF).* RFC 5869. Internet Engineering Task Force.
[https\://www\.rfc-editor.org/rfc/rfc5869](https://www.rfc-editor.org/rfc/rfc5869) [rfc-editor.org](https://www.rfc-editor.org/info/rfc5869/)[datatracker.ietf.org](https://datatracker.ietf.org/doc/rfc5869/)


7\. **Feng, M., Liu, X., &amp; Fu, P.** \(2026). *An ECC- and OT-based privacy-preserving authentication scheme for smart home systems.* Journal of King Saud University – Computer and Information Sciences, 38, 693.
[https\://doi.org/10.1007/s44443-026-01142-2](https://doi.org/10.1007/s44443-026-01142-2) [link.springer.com](https://link.springer.com/article/10.1007/s44443-026-01142-2)


8\. **Secure mutual authentication and automated access control for IoT smart home using cumulative Keyed-hash chain.** \(2019). *Journal of Information Security and Applications.*
[https\://www\.sciencedirect.com/science/article/pii/S2214212618306987](https://www.sciencedirect.com/science/article/pii/S2214212618306987) [sciencedirect.com](https://www.sciencedirect.com/science/article/pii/S2214212618306987)


9\. **Secure remote anonymous user authentication scheme for smart home environment.** \(2020). *Internet of Things, 9*, 100158.
[https\://doi.org/10.1016/j.iot.2020.100158](https://doi.org/10.1016/j.iot.2020.100158) [sciencedirect.com](https://www.sciencedirect.com/science/article/pii/S2542660520300019)


---

## 14\. Suggested Group Work Distribution

For a group of three students\:

| Member | Main responsibility | Deliverables |
|--------|--------|--------|
| Member 1 | Cryptographic protocol | RSA, ECDH, AES-GCM, registration and authentication |
| Member 2 | Security and privacy analysis | Attack scenarios, requirements, threat model, references |
| Member 3 | OMNeT++ simulation and performance | Network modules, experiments, metrics, graphs |

All members should understand the entire protocol because the professor expects everyone to participate in the presentation.

---

## 15\. Important Points Before Submission

There are several technical details your group must settle before presenting this as a completed implementation\:

1. **RSA and ECC are different cryptographic families.** This report uses them together in a hybrid protocol. If your professor's phrase "one crypto system" means one algorithm family only, confirm that RSA plus ECC is acceptable.
2. **The communication figures are estimates.** They depend on the exact credential encoding and message format. Recalculate them from your implemented packet structures.
3. **The security claims are informal.** They are not a formal proof. In particular, unlinkability depends on network metadata and the pseudonym rotation policy.
4. **Non-repudiation requires more than encryption.** It relies on digital signatures, trustworthy key ownership, and protected audit records.
5. **The simulation results are not available yet.** Do not put expected results in the report as if OMNeT++ has already measured them.

**My recommendation\:** Keep the main implementation as RSA-PSS + ECDH + AES-GCM + SHA-256. Treat RSA-OAEP and HMAC as supporting alternatives to discuss, not operations that must all run in every session. This gives the project a clear protocol, a manageable implementation, and a meaningful performance comparison.
