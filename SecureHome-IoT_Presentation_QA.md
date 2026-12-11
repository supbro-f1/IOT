# SecureHome-IoT — Presentation Questions & Answers

**Project:** *Privacy-Preserving and Traceable Authentication for Smart Home IoT Using a Hybrid Cryptographic System*  
**Repository:** https://github.com/supbro-f1/SecureHome-IoT

> **How to use this file:** Every answer is hidden inside a collapsible section. Click a question to reveal its answer. This works in GitHub Markdown and many Markdown editors that support HTML `<details>` tags.

## Important project facts — learn these first

- **Entities:** Smart IoT Device, Home Gateway, Trusted Authority (TA), and attacker.
- **Main cryptographic system:** RSA-PSS (signatures), ECDH P-256 (shared-secret agreement), HKDF-SHA-256 (session-key derivation), AES-128-GCM (authenticated encryption), and SHA-256 (hashing).
- **Authentication flow:** Four messages: M1 gateway challenge, M2 device authentication, M3 signed gateway confirmation, M4 AES-GCM protected confirmation.
- **Identity privacy:** Temporary pseudonymous credentials; the TA keeps the protected pseudonym-to-real-identity mapping.
- **Simulation honesty:** The OMNeT++ simulation models cryptographic validity outcomes and assumed CPU service times. It does **not** execute real RSA/ECDH/AES cryptographic operations. Its delays are model estimates, not hardware measurements.
- **Do not confuse the protocol with an earlier draft:** The current project README describes a **four-message** flow and the hybrid RSA-PSS/ECDH/AES-GCM design. If an older slide or document says three messages or ECC/ECDSA-only, update it to match the current repository before presenting.

---

# 1. General Project Questions

<details>
<summary>1. What is the main idea behind your project?</summary>

Our project proposes a privacy-preserving authentication system for smart-home IoT devices. It combines digital signatures, ephemeral key agreement, authenticated encryption, and temporary pseudonyms. The goal is to authenticate devices and the gateway, protect exchanged data, reduce identity exposure, and allow an authorized Trusted Authority to trace a device when necessary.
</details>

<details>
<summary>2. What problem are you trying to solve?</summary>

Smart-home devices exchange sensitive information and commands over networks that may be monitored or attacked. An attacker could impersonate a device, replay an old message, modify a command, or learn a device's identity from repeated communications. Our design addresses these risks through cryptographic authentication, fresh session values, encrypted communication, and pseudonymous credentials.
</details>

<details>
<summary>3. Why did you choose Smart Home IoT as your application?</summary>

A smart home contains devices such as locks, cameras, lights, and sensors that exchange sensitive information and sometimes control physical actions. Unauthorized access or modified commands can affect both privacy and safety. This makes smart homes a useful scenario for evaluating authentication, confidentiality, integrity, and privacy together.
</details>

<details>
<summary>4. Why is authentication important in IoT environments?</summary>

IoT devices often communicate automatically and may have limited user interfaces. The gateway must know whether a device is legitimate before accepting its data or commands. Authentication helps prevent unauthorized devices from joining the system or pretending to be trusted devices.
</details>

<details>
<summary>5. What makes your project different from a traditional authentication system?</summary>

The design does more than verify a device's identity. It combines mutual authentication, fresh ECDH session keys, AES-GCM protected communication, rotating pseudonymous credentials, credential caching, and authorized identity tracing. It also studies the privacy/performance trade-off between issuing a new pseudonym for every session and reusing a short-lived credential.
</details>

<details>
<summary>6. What is the main contribution of your project?</summary>

The proposed contribution is a smart-home authentication design that combines pseudonym rotation, gateway-side credential caching, and authorized identity tracing in one hybrid cryptographic protocol. The simulation evaluates the protocol's modeled behavior and the trade-off between stronger unlinkability and lower communication overhead.
</details>

<details>
<summary>7. Why did you choose a cryptography-based authentication scheme?</summary>

Cryptography provides mechanisms for proving possession of private keys, establishing shared secrets, protecting message confidentiality, and detecting message modification. These mechanisms allow devices and the gateway to communicate securely without relying only on passwords or trusting the wireless network.
</details>

<details>
<summary>8. What are the entities involved in your system?</summary>

There are three main legitimate entities: the IoT device, the Home Gateway, and the Trusted Authority. An attacker is also represented in the threat model. The device communicates with the gateway; the TA registers devices, issues credentials, stores identity mappings, and handles authorized tracing and revocation.
</details>

<details>
<summary>9. What is the role of the Trusted Authority?</summary>

The Trusted Authority registers devices, issues and signs pseudonymous credentials, stores the protected mapping between each pseudonym and the real device identity, and manages revocation. It is not contacted over the radio during every normal authentication session because credentials can be issued in advance.
</details>

<details>
<summary>10. What happens if an attacker tries to connect to the smart-home network?</summary>

The gateway checks whether the authentication challenge is pending and fresh, whether the credential is valid and not revoked or expired, whether the pseudonym has already been used when single-use mode is enabled, and whether the required signatures are valid. An attacker without the required private key or valid credential should be rejected.
</details>

<details>
<summary>11. Why do IoT devices need a lightweight authentication protocol?</summary>

Many IoT devices have limited CPU power, memory, battery capacity, and network bandwidth. Expensive cryptographic operations and large messages can increase delay and energy use. Our design therefore reuses a session key for protected data messages and optionally caches validated credentials to reduce repeated work and communication.
</details>

<details>
<summary>12. What are the limitations of your project?</summary>

The main limitations are that the simulation models cryptographic outcomes and assumed processing times rather than running real cryptographic operations; its CPU delays are therefore estimates. The model also simplifies the wireless network: it does not model MAC collisions/contention, walls, rooms, or a multi-hop mesh. The design additionally depends on secure key storage, correct nonce/IV handling, and trust in the TA.
</details>

# 2. Cryptography Questions

## RSA-PSS

<details>
<summary>13. What is RSA?</summary>

RSA is an asymmetric cryptographic algorithm that uses a public key and a private key. In this project, RSA-PSS is used for digital signatures: the private key signs an authentication message, and the corresponding public key verifies the signature.
</details>

<details>
<summary>14. Why did you choose RSA-PSS?</summary>

RSA-PSS is a standardized probabilistic signature scheme. It allows the gateway and devices to prove possession of their private signing keys and authenticate important protocol messages. The project uses RSA-PSS with SHA-256.
</details>

<details>
<summary>15. What is the difference between RSA encryption and RSA digital signatures?</summary>

RSA encryption is used to protect information so that only the holder of the corresponding private key can decrypt it. A digital signature is created with a private key and verified with the public key to provide authenticity and integrity evidence. Our main protocol uses RSA-PSS for signatures; it does not use RSA encryption to transport the session key.
</details>

<details>
<summary>16. How does RSA-PSS help authenticate a device?</summary>

The device signs the authentication data with its private signing key. The gateway verifies that signature using the public key contained in the TA-signed credential. A valid signature demonstrates that the sender possesses the private key associated with that credential, assuming the key has not been compromised.
</details>

<details>
<summary>17. Why did you choose RSA-3072?</summary>

RSA-3072 is the target key size in the project proposal and provides a stronger security margin than RSA-2048. The simulation also compares both sizes to show how the assumed signature-processing costs and message sizes affect modeled performance. The trade-off is that RSA-3072 signatures are larger and operations are more expensive.
</details>

<details>
<summary>18. What happens if someone steals a device's private key?</summary>

The attacker may be able to create valid signatures as that device until the compromise is detected and the credential is revoked. The TA should revoke the device credential, the gateway should invalidate cached copies, and the device should be re-registered with new keys. Secure key storage and prompt revocation are therefore essential.
</details>

## ECDH

<details>
<summary>19. What is ECDH?</summary>

Elliptic Curve Diffie–Hellman is a key-agreement protocol. Two parties generate ephemeral elliptic-curve key pairs and exchange public keys. Each party combines its own private value with the other party's public value to calculate the same shared secret without sending that secret across the network.
</details>

<details>
<summary>20. Why do we need ECDH in this project?</summary>

ECDH establishes a fresh shared secret between the device and gateway. That shared secret is then passed through HKDF-SHA-256 to derive the AES session key used to protect the confirmation and subsequent communication.
</details>

<details>
<summary>21. What is the difference between ECDH and RSA?</summary>

ECDH is used for key agreement: it allows two parties to derive a shared secret. RSA-PSS is used for digital signatures and authentication. They have different roles, so the project uses both rather than treating them as interchangeable.
</details>

<details>
<summary>22. Does ECDH encrypt messages directly?</summary>

No. ECDH establishes a shared secret; it is not itself an encryption algorithm. The shared secret is processed by HKDF to derive a symmetric key, and AES-128-GCM uses that key to encrypt and authenticate messages.
</details>

<details>
<summary>23. How do two devices establish the same secret key without transmitting it?</summary>

The device calculates the shared secret using its ephemeral private key and the gateway's ephemeral public key. The gateway calculates it using its own ephemeral private key and the device's ephemeral public key. The mathematics of ECDH makes the resulting shared secrets equal, while the private values remain local.
</details>

<details>
<summary>24. Why did you choose the P-256 elliptic curve?</summary>

P-256 is a widely used standardized elliptic curve with broad cryptographic-library support. It offers a practical balance of security and computational cost for key agreement. The project uses ephemeral ECDH P-256 public keys in the session handshake.
</details>

## AES-GCM, SHA-256, and HKDF

<details>
<summary>25. What is AES?</summary>

AES is a symmetric encryption algorithm. The same secret key is used to encrypt and decrypt data. Our design uses AES-128-GCM for protecting communication after the session key has been established.
</details>

<details>
<summary>26. Why did you choose AES-128-GCM?</summary>

AES-128-GCM provides authenticated encryption: it protects message confidentiality and produces an authentication tag that detects unauthorized modification. It is suitable for protecting telemetry and confirmation messages after the parties establish a shared session key.
</details>

<details>
<summary>27. What does GCM stand for?</summary>

GCM stands for Galois/Counter Mode. It is an operating mode for AES that provides encryption and an authentication tag. The receiver checks the tag before accepting the decrypted message.
</details>

<details>
<summary>28. What is the difference between AES encryption and AES-GCM?</summary>

AES is the block cipher. GCM is a mode that uses AES to provide authenticated encryption. Using AES-GCM gives confidentiality and integrity/authenticity protection for data, rather than encryption alone.
</details>

<details>
<summary>29. How does AES-GCM provide both confidentiality and integrity?</summary>

AES-GCM encrypts the plaintext into ciphertext and computes an authentication tag over the protected data and any associated authenticated data. The receiver verifies the tag during decryption. If the ciphertext, tag, nonce, key, or associated data is inconsistent, verification fails and the message must be rejected.
</details>

<details>
<summary>30. What happens if an attacker modifies an encrypted message?</summary>

The modified ciphertext will not match the expected authentication tag. AES-GCM verification fails, so the receiver rejects the message instead of accepting modified plaintext.
</details>

<details>
<summary>31. What is SHA-256?</summary>

SHA-256 is a cryptographic hash function that maps input data to a 256-bit digest. It is used as part of the signature processing and key-derivation design. Hashing is not encryption: it does not provide a way to recover the original message.
</details>

<details>
<summary>32. Is hashing the same as encryption?</summary>

No. Encryption is reversible with the appropriate key, while a cryptographic hash is designed to be one-way. SHA-256 produces a fixed-length digest; it does not hide information in the same way as AES encryption.
</details>

<details>
<summary>33. What is HKDF?</summary>

HKDF is a key-derivation function. It takes input keying material, such as the ECDH shared secret, and derives cryptographically suitable keys. In our design, HKDF-SHA-256 derives the AES session key using the shared secret and session context.
</details>

<details>
<summary>34. Why do we need HKDF after ECDH?</summary>

The raw ECDH output is shared secret material, not a key that should automatically be used directly for every purpose. HKDF extracts and expands that material into a key with the required length and context. It also makes it easier to separate keys for different purposes if the design is extended.
</details>

<details>
<summary>35. Why didn't you use only one cryptographic algorithm?</summary>

No single algorithm provides every required function. RSA-PSS provides signatures, ECDH establishes a shared secret, HKDF derives a session key, AES-GCM provides authenticated encryption, and SHA-256 supports hashing and derivation. The algorithms form one integrated hybrid system, with each performing a different job.
</details>

# 3. Authentication Protocol Questions

<details>
<summary>36. Explain your authentication protocol step by step.</summary>

First, the device is registered with the TA and receives a TA-signed temporary credential. During authentication, the gateway sends M1, a signed challenge containing its nonce, ephemeral ECDH public key, and session ID. The device verifies the gateway and replies with M2, containing its credential, a fresh device nonce, its ECDH public key, and its signature. The gateway checks the challenge, credential, revocation/expiry status, pseudonym-use policy, and device signature. Both sides derive the same ECDH secret and use HKDF to derive a session key. The gateway sends M3, a signed confirmation, and M4, an AES-GCM-protected confirmation. After successful verification, the secure session is established.
</details>

<details>
<summary>37. How many messages are exchanged during authentication?</summary>

The current project design uses four protocol messages: M1 gateway challenge, M2 device authentication response, M3 signed gateway confirmation, and M4 encrypted session confirmation. A separate initial REQ packet may be used by the simulation to request a challenge; it is not one of the four main authentication messages.
</details>

<details>
<summary>38. What happens in the first authentication message?</summary>

The gateway generates a fresh nonce, an ephemeral ECDH public key, and a unique session ID. It signs the challenge using its RSA private key and sends these values with the signature in M1. The device verifies the gateway signature before proceeding.
</details>

<details>
<summary>39. Why does the device generate a nonce?</summary>

The device nonce provides freshness and binds the response to the current authentication exchange. It helps prevent an old response from being reused in a different session.
</details>

<details>
<summary>40. What is a nonce?</summary>

A nonce is a value intended to be used once in a particular cryptographic context. A fresh unpredictable nonce helps distinguish a new protocol run from an old recorded one.
</details>

<details>
<summary>41. Why do you need nonces instead of simply using timestamps?</summary>

Nonces provide freshness without requiring perfectly synchronized clocks between devices. Timestamps can be useful, but they require clock management and a policy for acceptable time differences. Our protocol uses fresh nonces together with a session ID and pending-challenge checks.
</details>

<details>
<summary>42. What happens if two devices generate the same nonce?</summary>

A nonce collision is undesirable because it can weaken freshness checks and, for AES-GCM IVs, reuse can be catastrophic. The implementation should use a cryptographically secure random-number generator and sufficiently large values. The simulation's random values are model values and should not be presented as production-grade cryptographic randomness.
</details>

<details>
<summary>43. How does the Home Gateway verify the device's identity?</summary>

The gateway checks the TA-signed credential to obtain a trusted association between the temporary pseudonym and the device's public signing key. It then verifies the device's RSA-PSS signature over the session-bound authentication data. It also checks expiry, revocation, freshness, and pseudonym-use rules.
</details>

<details>
<summary>44. How does the device verify the Home Gateway?</summary>

The device verifies the RSA-PSS signature on the gateway's M1 challenge using the gateway's certified public key. It later verifies the gateway's signed confirmation in M3. This prevents the device from accepting a gateway that cannot prove possession of the expected private key.
</details>

<details>
<summary>45. How do you prevent an unauthorized device from joining the network?</summary>

The gateway requires a valid TA-issued credential and a valid device signature. It also checks freshness, session binding, expiry, revocation, and whether the pseudonym has already been used under the selected policy. An attacker who lacks the device's private key cannot produce a valid signature.
</details>

<details>
<summary>46. What happens after successful authentication?</summary>

Both parties have derived the same session key through ECDH and HKDF. They complete the AES-GCM confirmation exchange and then use AES-128-GCM to protect telemetry and other application messages.
</details>

<details>
<summary>47. How is the session key generated?</summary>

The device and gateway independently calculate the same ECDH shared secret using their own ephemeral private key and the other party's ephemeral public key. They then run HKDF-SHA-256 with the session context, including the session ID, to derive the AES session key.
</details>

<details>
<summary>48. Is the session key permanent or temporary?</summary>

It is temporary and specific to a session. Ephemeral ECDH key pairs are used to establish it. A new session should derive a new key rather than reuse a permanent encryption key for all communication.
</details>

<details>
<summary>49. What happens if authentication fails?</summary>

The receiving party terminates or rejects the current session and does not accept protected application data as part of that session. The gateway records the rejection reason, such as an invalid signature, expired or revoked credential, replay, unknown session, or invalid AES-GCM tag.
</details>

<details>
<summary>50. Why do you use four messages instead of two?</summary>

The four-message design separates the gateway's signed challenge, the device's signed response, the gateway's signed confirmation, and the encrypted confirmation. This supports mutual authentication, session binding, key establishment, and confirmation that the derived session key works in both directions. Fewer messages may be possible in a redesigned protocol, but the message sequence must still provide the same security properties.
</details>

# 4. Security and Privacy Requirements

<details>
<summary>51. What does privacy preservation mean in your project?</summary>

It means limiting the information exposed to unauthorized observers. The device uses a temporary pseudonym instead of sending its permanent identity during normal authentication, and AES-GCM encrypts sensitive communication payloads.
</details>

<details>
<summary>52. How does your system protect users' private information?</summary>

The design reduces identity exposure through temporary pseudonymous credentials and protects message contents with AES-GCM. However, pseudonyms do not hide every network-level identifier or traffic pattern, so the design does not claim perfect anonymity against all forms of traffic analysis.
</details>

<details>
<summary>53. Can an attacker read the transmitted data?</summary>

An observer can capture radio traffic, but should not be able to read AES-GCM-protected payloads without the session key. Public protocol fields such as packet sizes and timing may still be observable, and traffic analysis remains a limitation.
</details>

<details>
<summary>54. What is unlinkability?</summary>

Unlinkability means an unauthorized observer should not be able to determine that two separate authentication sessions belong to the same device. The design supports this by rotating temporary pseudonyms and corresponding credentials, especially in per-session mode.
</details>

<details>
<summary>55. Why is unlinkability important in IoT?</summary>

Repeated use of a stable identifier can allow observers to track a device and infer household behavior, such as when a sensor or lock is active. Rotating pseudonyms reduces the ability to associate separate sessions with one device.
</details>

<details>
<summary>56. How do pseudonyms help achieve unlinkability?</summary>

Instead of transmitting a permanent device identity, the device presents a temporary pseudonym in its credential. In per-session mode, it receives a new pseudonym and credential for each session, reducing the use of stable identifiers that could link sessions.
</details>

<details>
<summary>57. Can an attacker identify that two messages came from the same device?</summary>

The protocol aims to make this harder at the application-authentication layer by rotating pseudonyms. It cannot guarantee that all traffic is unlinkable: an attacker may still correlate messages using IP or MAC addresses, timing, packet sizes, radio characteristics, or repeated traffic patterns. In short-lived credential mode, sessions using the same cache tag can also be linked during that credential's validity.
</details>

<details>
<summary>58. What is the difference between anonymity and unlinkability?</summary>

Anonymity means an observer cannot determine the real identity of an entity. Unlinkability means an observer cannot determine whether different actions or sessions belong to the same entity. A device might be anonymous under a pseudonym but still linkable if it reuses that pseudonym.
</details>

<details>
<summary>59. How does your project provide message authentication?</summary>

RSA-PSS signatures authenticate the important handshake messages and prove possession of the corresponding private signing key. After the session is established, AES-GCM authentication tags protect the data messages between parties sharing the session key.
</details>

<details>
<summary>60. What prevents an attacker from pretending to be a legitimate device?</summary>

The gateway requires a valid TA-issued credential and a valid RSA-PSS signature made by the private key associated with the credential. Without that private key, the attacker cannot create a valid device signature, assuming the cryptographic implementation and key storage are secure.
</details>

<details>
<summary>61. What is message integrity?</summary>

Message integrity means the receiver can detect whether a message was changed in transit. The protocol uses signatures for authentication messages and AES-GCM tags for protected communication data.
</details>

<details>
<summary>62. What happens if an attacker changes one bit of an encrypted message?</summary>

The AES-GCM authentication-tag verification should fail. The receiver rejects the message rather than accepting modified plaintext.
</details>

<details>
<summary>63. What is non-repudiation?</summary>

Non-repudiation is the ability to provide evidence that a particular entity signed a message, making it harder for that entity to credibly deny the action later. RSA-PSS signatures support this because the signature is generated with the entity's private key and verified with its public key.
</details>

<details>
<summary>64. Can a device deny sending a signed message?</summary>

A valid signature is evidence that the corresponding private key was used to sign the message. However, strong real-world non-repudiation also depends on secure private-key control, trustworthy identity-to-key registration, audit records, and protection against key compromise. A signature alone does not prove which human operated a device.
</details>

<details>
<summary>65. Why do you need traceability if you already provide unlinkability?</summary>

They address different needs. Unlinkability protects devices from being tracked by ordinary observers during normal communication. Traceability allows an authorized authority to identify a device when investigating abuse, compromise, or malicious behavior. The design separates ordinary network observation from authorized identity recovery.
</details>

<details>
<summary>66. Who can identify a device behind a pseudonym?</summary>

The Trusted Authority can do so through its protected pseudonym-to-real-identity mapping, but only through an authorized tracing process. Ordinary network observers should not have access to that mapping.
</details>

<details>
<summary>67. How does the Trusted Authority help identify suspicious devices?</summary>

When the gateway detects suspicious behavior, it can report the pseudonym to the TA. The TA checks the authorization for tracing and uses its protected mapping to identify the real device. The TA can then revoke the device's credential if appropriate.
</details>

# 5. Attacks and Threat Model

<details>
<summary>68. What is a replay attack?</summary>

A replay attack occurs when an attacker records a previously valid message and transmits it again later in an attempt to make the receiver accept an old request or response as new.
</details>

<details>
<summary>69. How does your project prevent replay attacks?</summary>

The protocol binds messages to fresh nonces and a unique session ID. The gateway checks that a response matches a currently pending challenge and rejects previously used or stale session values. The simulation includes a replayer role that resends an overheard authentication message.
</details>

<details>
<summary>70. What happens if an attacker captures a valid authentication message and sends it again?</summary>

The gateway checks whether the message belongs to a pending session and whether its nonce and session ID are fresh. A previously accepted response no longer matches a valid pending challenge, so it is rejected as a replay.
</details>

<details>
<summary>71. What is an impersonation attack?</summary>

An impersonation attack occurs when an attacker pretends to be a legitimate device or gateway. The attacker may attempt to send forged authentication messages to gain access or deceive another participant.
</details>

<details>
<summary>72. How does your system prevent device impersonation?</summary>

The gateway verifies the TA-issued credential and the device's RSA-PSS signature. A forged identity or invented credential is rejected, and a valid signature cannot be generated without the corresponding private key.
</details>

<details>
<summary>73. What is a man-in-the-middle attack?</summary>

A man-in-the-middle attacker positions themselves between two communicating parties and attempts to intercept, modify, or relay their messages. Mutual signature verification and binding the nonces, session ID, and ECDH public keys into the signed handshake messages help detect substitution and impersonation.
</details>

<details>
<summary>74. How can an attacker modify messages during communication?</summary>

An attacker may alter a handshake field, ciphertext, or authentication tag. Changes to signed handshake data should cause signature verification to fail, while changes to AES-GCM-protected data should cause tag verification to fail.
</details>

<details>
<summary>75. What happens if an attacker intercepts the ECDH public keys?</summary>

ECDH public keys are designed to be exchanged openly. Intercepting them does not reveal the private ECDH values or shared secret. However, the public keys must be authenticated and bound to the handshake; otherwise, a man-in-the-middle could substitute their own keys. Our signed messages bind the ECDH public keys to the authentication exchange.
</details>

<details>
<summary>76. Can an attacker generate a valid digital signature without the private key?</summary>

Under the security assumptions of RSA-PSS and correct key sizes and implementation, generating a valid signature without the corresponding private key should be computationally infeasible. If the private key is stolen, the attacker may be able to sign messages, which is why key protection and revocation matter.
</details>

<details>
<summary>77. What happens if the Home Gateway is compromised?</summary>

A compromised gateway can disrupt authentication, observe data it legitimately decrypts, or misuse its own credentials. The design cannot fully protect devices from a fully compromised trusted gateway. Recovery would require isolating and replacing the gateway, revoking its credentials, and re-establishing trust.
</details>

<details>
<summary>78. What happens if the Trusted Authority is compromised?</summary>

This is a serious central-trust failure. An attacker who controls the TA may issue fraudulent credentials, alter identity mappings, or misuse tracing and revocation. The TA therefore needs strong access control, protected signing keys, audit logs, backups, and a recovery/re-keying procedure.
</details>

<details>
<summary>79. What happens if an authorized IoT device becomes malicious?</summary>

Cryptography may still correctly authenticate that device because it has a valid credential and private key. The gateway can use application-level checks to detect implausible behavior, report the pseudonym to the TA, and request tracing and revocation. The simulation demonstrates this distinction: it can accept a cryptographically valid but misbehaving device packet before the external plausibility check triggers tracing/revocation.
</details>

<details>
<summary>80. How do you revoke a compromised device?</summary>

The TA marks the credential as revoked and distributes the revocation information to the gateway. The gateway rejects the revoked credential and invalidates any cached credential entry. The device must be re-registered with new credentials and keys before it can be trusted again.
</details>

<details>
<summary>81. Can an attacker perform a denial-of-service attack against your system?</summary>

An attacker may flood the gateway with requests and consume bandwidth or processing resources. The design reduces some unnecessary expensive work by performing cheap checks—such as pending-session, nonce, expiry, revocation, and cache checks—before RSA verification. However, this does not eliminate denial-of-service attacks; rate limiting, resource quotas, filtering, and network-level protections would also be needed.
</details>

## Scenario-based questions

<details>
<summary>82. Scenario: An attacker captures an authentication request and sends it again. What happens?</summary>

The gateway checks whether the response belongs to a currently pending challenge and matches the fresh nonce and session ID. A captured old response does not satisfy the current session checks and is rejected as a replay.
</details>

<details>
<summary>83. Scenario: An attacker modifies encrypted sensor data while it is being transmitted. How does your system detect it?</summary>

The receiver verifies the AES-GCM authentication tag. Because the modified ciphertext no longer matches the expected tag, verification fails and the data is rejected.
</details>

<details>
<summary>84. Scenario: A legitimate IoT device gets compromised. What can you do?</summary>

The gateway reports suspicious behavior to the TA using the device's pseudonym. Through an authorized process, the TA traces the pseudonym to the real device identity, revokes its credential, and distributes the revocation status. The device should then be re-registered with new keys after remediation.
</details>

<details>
<summary>85. Scenario: An attacker obtains a device's pseudonym. Can they identify the real device?</summary>

The pseudonym does not directly reveal the real identity. The mapping is stored by the TA and is not available to ordinary observers. However, an attacker may still attempt traffic correlation using metadata, so pseudonymization alone does not guarantee complete anonymity.
</details>

<details>
<summary>86. Scenario: The Trusted Authority becomes unavailable. Can devices continue communicating?</summary>

Devices with already issued, unexpired, non-revoked credentials may still authenticate with the gateway because the TA is not contacted during every normal session. However, new registration, credential renewal, authorized tracing, and fresh revocation updates may be delayed. This creates an availability and revocation-freshness trade-off.
</details>

# 6. OMNeT++ Simulation Questions

<details>
<summary>87. Why did you choose OMNeT++?</summary>

OMNeT++ is a discrete-event simulation framework suited to modeling communication networks and distributed systems. It lets us represent devices, a gateway, a Trusted Authority, attackers, message exchange, processing queues, and performance metrics in a controlled experiment.
</details>

<details>
<summary>88. What is OMNeT++?</summary>

OMNeT++ is a modular, component-based discrete-event simulation framework. A model is built from modules that exchange messages, and the simulation engine processes events over simulated time.
</details>

<details>
<summary>89. What is the difference between a simulation and a real implementation?</summary>

A simulation is an abstract model of system behavior under specified assumptions. A real implementation runs actual software and cryptographic algorithms on real hardware and a real network. Simulation is useful for controlled comparisons, but its results depend on the accuracy of the model and assumptions.
</details>

<details>
<summary>90. What are the main modules in your simulation?</summary>

The main modules are IoTDevice, HomeGateway, TrustedAuthority, Medium, and Attacker. The gateway also collects monitoring statistics rather than using a separate pass-through monitor module. Their roles are documented in `simulation/README.md`.
</details>

<details>
<summary>91. What is the responsibility of the IoTDevice module?</summary>

It represents a constrained smart-home device. It runs the M1–M4 authentication state machine, maintains its own modeled CPU queue, handles session timeouts and retries, sends AES-GCM-protected telemetry in the model, and supports per-session or short-lived credential policies.
</details>

<details>
<summary>92. What does the HomeGateway module do?</summary>

It processes authentication messages, performs the modeled signature and credential checks, manages the credential cache and revocation list, handles session state, processes protected data packets, and records performance and attack-decision statistics. It performs cheap validation checks before modeled expensive RSA verification.
</details>

<details>
<summary>93. What is the purpose of the TrustedAuthority module?</summary>

It models device registration, pseudonymous credential issuance, the protected mapping between pseudonyms and real identities, identity tracing, and credential revocation. TA issuance and tracing are modeled as protected/off-radio interactions rather than normal radio messages.
</details>

<details>
<summary>94. What is the role of the Attacker module?</summary>

It models different attacker roles: a forger that attempts device impersonation, a replayer that resends an overheard M2, a modifier that changes an AES-GCM data packet, and a rogue gateway that sends a forged M1 challenge. The simulation uses ground-truth labels only to count outcomes, not to make security decisions.
</details>

<details>
<summary>95. How do the modules communicate?</summary>

The IoT devices, gateway, and attackers exchange modeled packets through the Medium module, which represents the shared home radio network. The TA uses modeled protected/off-radio interactions with the gateway rather than being contacted over the radio for every session.
</details>

<details>
<summary>96. How do you simulate authentication?</summary>

The modules implement the protocol state machine and exchange packets representing REQ and M1–M4. The model checks flags and state such as signature validity, credential validity, nonce/session freshness, expiry, revocation, and AES-GCM tag validity. It also models processing queues and assumed operation costs.
</details>

<details>
<summary>97. How do you simulate replay attacks?</summary>

The replayer records an authentication response and sends it again. The gateway's modeled checks detect that it does not match a valid pending challenge or is no longer fresh, and it counts the packet as replayed and rejected.
</details>

<details>
<summary>98. How do you measure authentication delay?</summary>

The simulation records the time from the start of an authentication attempt to its completion. This includes modeled message transmission and modeled processing/queueing delays. The reported delay depends on assumed cryptographic service times and should not be described as a real-device benchmark.
</details>

<details>
<summary>99. How do you calculate communication overhead?</summary>

The analyzer sums modeled packet byte lengths for the device-side transmissions it counts, including the request, M2, and data traffic. It is important to compare configurations using the same definition. This figure is not the total bytes of every message in a complete bidirectional session and excludes lower-layer network headers.
</details>

<details>
<summary>100. How do you evaluate scalability?</summary>

The Scale experiment varies the number of IoT devices across 5, 10, 20, 40, and 80 devices, and compares per-session credentials with short-lived credential reuse. It observes authentication delay, bytes per session, CPU utilization, processing delay, cache-hit rate, and timeouts.
</details>

<details>
<summary>101. What happens when the number of IoT devices increases?</summary>

In the model, gateway CPU utilization and processing load increase as more devices participate. The 80-device scenarios also show a small number of timeouts. Authentication delay remains broadly similar in the reported runs, but the results are model-dependent and should not be generalized to real hardware without benchmarking.
</details>

<details>
<summary>102. Does the simulation implement actual RSA and AES cryptographic operations?</summary>

No. The current OMNeT++ simulation models cryptographic outcomes using validity fields such as `sigValid`, `credValid`, and `tagValid`, and it uses assumed CPU service times for operations. It does not execute real RSA-PSS verification, ECDH, HKDF, or AES-GCM encryption/decryption. The simulation is therefore a protocol and performance model, not a cryptographic implementation.
</details>

<details>
<summary>103. What are the limitations of your simulation?</summary>

Cryptographic operations are modeled rather than executed, and CPU timings are assumptions rather than measured benchmarks. The radio model does not include MAC collisions/contention, walls, rooms, or multi-hop networking. Network-level unlinkability based on IP/MAC identifiers is also outside the current model. These limitations are documented in `simulation/README.md`.
</details>

# 7. Performance and Results Questions

<details>
<summary>104. What metrics did you use to evaluate your project?</summary>

The simulation reports authentication delay, communication overhead in bytes per session, authentication success and attack-rejection outcomes, gateway and device CPU utilization, processing/queueing delay, credential-cache hit rate, and timeouts.
</details>

<details>
<summary>105. What is authentication delay?</summary>

Authentication delay is the elapsed simulated time between starting an authentication attempt and completing it. It includes modeled transmission and processing time. It is not a measured real-device latency.
</details>

<details>
<summary>106. What is communication overhead?</summary>

Communication overhead is the number of bytes transmitted for the traffic counted by the analyzer. It helps compare how much communication different protocol configurations require. The project reports device-side bytes per session for the Scale experiment, not the total size of every bidirectional handshake message.
</details>

<details>
<summary>107. What is the authentication success rate?</summary>

It is the proportion of legitimate authentication attempts that complete successfully out of the relevant attempts. In the Attacks experiment, 1,786 of 1,799 honest packets were accepted (99.28%); the remaining 13 were counted as no-session outcomes in the model.
</details>

<details>
<summary>108. How does the system perform with 20 IoT devices?</summary>

In the Scale experiment with 20 devices and per-session credentials, the reported mean authentication delay is 26.11 ms and the device-side communication overhead is 1,608 bytes per session. The modeled gateway CPU utilization is 0.71%, and device CPU utilization is 0.16%. These figures inherit the simulation's assumed CPU timings and are not hardware measurements.
</details>

<details>
<summary>109. What happens when you increase the number of devices?</summary>

The model shows gateway CPU utilization increasing as the device count rises: for per-session credentials it is 0.18% at 5 devices and 2.84% at 80 devices. Mean authentication delay stays around 26 ms in these particular modeled runs, and the 80-device runs report two timeouts. These are results of the current simulation assumptions, not a guarantee for a real deployment.
</details>

<details>
<summary>110. Does adding more cryptographic operations increase authentication delay?</summary>

Generally, yes. More signature generation, signature verification, key agreement, or encryption operations require more processing. The simulation represents this using assumed service times. Actual impact must be measured using the intended cryptographic library and target hardware.
</details>

<details>
<summary>111. How does caching affect performance?</summary>

Credential caching lets the gateway avoid repeatedly processing the full TA-signed credential in short-lived mode. In the 20-device Scale experiment, short-lived mode reduces modeled mean delay from 26.11 ms to 25.39 ms and bytes per session from 1,608 to 1,118. The trade-off is that sessions using the same short-lived credential/cache tag are linkable during that credential's validity.
</details>

<details>
<summary>112. Why is performance important in IoT?</summary>

IoT devices may have limited processing power, memory, battery capacity, and bandwidth. A protocol that is secure but too slow or expensive may be unsuitable for constrained devices. Performance evaluation helps identify the cost of security and possible optimizations.
</details>

<details>
<summary>113. Is your protocol suitable for resource-constrained devices?</summary>

The design attempts to reduce repeated work through session-key reuse, credential caching, and avoiding a separate MAC on AES-GCM-protected packets. However, RSA-PSS and ECDH still have computational costs. The current simulation uses assumed slowdown factors; real suitability must be verified on the target device hardware.
</details>

<details>
<summary>114. How did you obtain the 26.11 ms result?</summary>

It comes from the Scale experiment's 20-device, perSession configuration and is the mean authentication delay reported by `results/simulation/summary.md`. It is calculated by the simulation from modeled message and processing delays. The processing component uses assumed service-time constants, so 26.11 ms is a simulation result, not a measured benchmark.
</details>

<details>
<summary>115. What does 1,608 bytes represent?</summary>

It is the reported device-side bytes-per-session figure for the 20-device perSession Scale configuration. The analyzer counts the device-side traffic it defines, including the request, M2, and data traffic. It is not the sum of every byte in all four handshake messages in both directions.
</details>

<details>
<summary>116. Is 1,608 bytes considered high or low?</summary>

It should be judged relative to the comparison configuration and the application requirements, not in isolation. In the model, short-lived credential caching reduces the 20-device figure to 1,118 bytes per session. Whether that is acceptable in a real smart-home network depends on radio technology, message frequency, bandwidth, and the required privacy policy.
</details>

<details>
<summary>117. Why is the authentication failure rate not zero?</summary>

The honest packet row reports 13 no-session outcomes out of 1,799 received packets. These are model outcomes associated with packets that did not have an active session, rather than proof that the cryptographic protocol randomly failed. The team should explain the exact simulation conditions and avoid describing every rejected packet as a cryptographic failure.
</details>

<details>
<summary>118. Are these results from real devices or simulated experiments?</summary>

They are OMNeT++ simulation results. Packet sizes and modeled accept/reject decisions follow the simulation model, while CPU service times are assumed values. They are not measurements from physical IoT devices.
</details>

<details>
<summary>119. How do you know your results are reliable?</summary>

The experiments use repeatable configurations and multiple repetitions for the reported comparisons. However, the reliability of the numerical delays is limited by the assumed processing times and simplified network model. The next validation step is to benchmark real cryptographic operations and replace the assumptions, then rerun the simulation.
</details>

# 8. Difficult / Critical Questions

<details>
<summary>120. Why didn't you use ECC instead of RSA?</summary>

The project does use elliptic-curve cryptography for ECDH key agreement, but it uses RSA-PSS for digital signatures. The design separates the roles: ECDH establishes a shared secret, while RSA-PSS provides signatures and authentication. An ECC signature scheme could be evaluated as an alternative, but it would be a different design choice and should be compared for signature size, processing cost, security, and implementation support.
</details>

<details>
<summary>121. Why do you need both RSA and ECDH?</summary>

They solve different problems. RSA-PSS signs and verifies messages to authenticate the parties. ECDH allows the parties to establish a shared secret for symmetric encryption. Using both provides authenticated key agreement when the ECDH public keys are correctly bound to the signed handshake.
</details>

<details>
<summary>122. Can unlinkability conflict with traceability?</summary>

There is a design tension, but they can coexist under controlled access. Ordinary observers see temporary pseudonyms and should not be able to resolve them to real identities. The TA holds the protected mapping and can reveal the identity only through an authorized tracing process. Reusing a pseudonym or cache tag for multiple sessions weakens unlinkability during its validity.
</details>

<details>
<summary>123. How can you guarantee non-repudiation?</summary>

We should not claim that a signature alone guarantees complete non-repudiation. RSA-PSS provides cryptographic evidence that a private key signed a message. Stronger non-repudiation also requires secure key storage, reliable credential-to-device registration, protected audit logs, trusted time/context where needed, and a process for handling compromised keys.
</details>

<details>
<summary>124. What if a session key is leaked?</summary>

An attacker who obtains the current session key may be able to read or forge traffic protected by that key for that session. The system should terminate the affected session, establish a new session using fresh ephemeral ECDH values, and investigate the source of compromise. Proper ephemeral key handling and deletion reduce the impact of later compromise, but the exact forward-secrecy claim depends on implementation details.
</details>

<details>
<summary>125. Does your project provide forward secrecy?</summary>

The design uses ephemeral ECDH key pairs, which can support forward secrecy if each session uses fresh ephemeral private values, authentication correctly binds the exchanged public keys, and ephemeral secrets are securely erased. We should claim forward secrecy only after confirming these requirements in the actual implementation. The current simulation does not execute cryptography and cannot prove forward secrecy.
</details>

<details>
<summary>126. Can your system handle thousands of IoT devices?</summary>

The current simulation evaluates up to 80 devices, so it does not demonstrate performance at thousands of devices. The architecture includes caching and per-node processing queues, but a larger-scale experiment and real benchmarks would be required before making that claim. A future evaluation should test larger device populations, concurrent authentication bursts, and gateway bottlenecks.
</details>

<details>
<summary>127. Is your system actually lightweight?</summary>

It includes optimizations intended to reduce repeated communication and processing, but RSA-PSS and ECDH are not cost-free for constrained devices. The simulation uses assumed CPU costs and therefore cannot prove real-world lightweight performance. We need measurements on representative IoT hardware before making a strong claim.
</details>

<details>
<summary>128. Why should we trust your simulation results if you have not implemented actual cryptography?</summary>

The simulation is useful for studying the protocol state machine, message exchange, modeled attack decisions, communication sizes, and the effect of assumed processing costs. It does not prove the cryptographic algorithms are correctly implemented or provide measured hardware performance. We clearly state this limitation and identify real cryptographic integration and benchmarking as future work.
</details>

<details>
<summary>129. What is the biggest weakness of your project?</summary>

The biggest limitation is the gap between a protocol-level simulation and a real cryptographic implementation. The model represents signature and tag validity through flags and uses assumed CPU service times. A real deployment would need actual cryptographic-library integration, secure random generation, secure key storage, nonce/IV lifecycle management, and testing on target IoT hardware.
</details>

<details>
<summary>130. What happens if the gateway goes offline?</summary>

Devices cannot use that gateway to complete normal authentication or communicate through it. The current architecture has a central gateway role and does not provide a fully redundant gateway failover design. A production system would need redundancy, recovery, and secure re-authentication procedures.
</details>

<details>
<summary>131. What would you improve in the future?</summary>

First, integrate real RSA-PSS, ECDH, HKDF, and AES-GCM operations using a maintained cryptographic library. Second, benchmark them on the actual gateway and constrained devices and replace the simulation's assumed service times. Third, improve the network model with MAC contention, collisions, retransmissions, walls, and realistic traffic. Finally, strengthen key lifecycle, revocation, rate limiting, and formal protocol analysis.
</details>

# 9. Questions About Your Team

<details>
<summary>132. How did you divide the work between team members?</summary>

Answer using your team's actual task allocation. Explain who handled the protocol design, cryptographic analysis, OMNeT++ implementation, experiments, documentation, and presentation. Do not claim a contribution that a team member did not make.
</details>

<details>
<summary>133. What was your individual contribution?</summary>

Give a specific and honest explanation of the files, design decisions, experiments, analysis, or documentation you personally completed. Be ready to explain one technical decision and one challenge from your own work.
</details>

<details>
<summary>134. Which part was the most challenging?</summary>

A strong answer is integrating several cryptographic mechanisms into one coherent authentication flow while balancing privacy and performance. The simulation also requires careful separation between modeled cryptographic outcomes and real cryptographic execution.
</details>

<details>
<summary>135. What did you learn from this project?</summary>

We learned how digital signatures, key agreement, key derivation, authenticated encryption, pseudonyms, and revocation fit together in an IoT authentication design. We also learned that simulation assumptions must be clearly distinguished from measurements and that security requirements can involve trade-offs.
</details>

<details>
<summary>136. What would be the next step toward implementing this system in a real smart home?</summary>

Implement the protocol using a real cryptographic library, test it on representative IoT hardware and a gateway, use a cryptographically secure random-number generator, secure private-key storage, and correct AES-GCM nonce management. Then benchmark latency, memory, energy, and communication overhead and conduct a thorough security review.
</details>

<details>
<summary>137. What is the most important thing your project demonstrates?</summary>

It demonstrates how a hybrid cryptographic design can combine mutual authentication, session-key establishment, authenticated encryption, pseudonymous identity protection, and authorized traceability in a smart-home IoT scenario. It also demonstrates why performance and privacy trade-offs must be evaluated transparently.
</details>

# 10. The 15 Highest-Priority Questions — Quick Revision

<details>
<summary>138. What problem does your project solve?</summary>

It addresses unauthorized access, device impersonation, replay, message modification, and identity exposure in smart-home IoT communication.
</details>

<details>
<summary>139. Explain the authentication protocol step by step.</summary>

M1: the gateway sends a signed challenge with a nonce, ECDH public key, and session ID. M2: the device sends its TA-signed pseudonymous credential, fresh nonce, ECDH public key, and signature. Both sides derive a shared secret with ECDH and a session key with HKDF. M3: the gateway sends a signed confirmation. M4: the gateway sends an AES-GCM-protected confirmation. Successful verification establishes the secure session.
</details>

<details>
<summary>140. Why did you choose RSA-PSS, ECDH, AES-GCM, and SHA-256?</summary>

RSA-PSS provides digital signatures; ECDH establishes a shared secret; HKDF-SHA-256 derives the session key; AES-128-GCM encrypts and authenticates communication; SHA-256 supports hashing and key derivation.
</details>

<details>
<summary>141. How does your system prevent replay attacks?</summary>

It uses fresh nonces, unique session IDs, pending-challenge checks, and used-credential/pseudonym checks according to the credential policy.
</details>

<details>
<summary>142. How do you achieve unlinkability and traceability together?</summary>

Rotating pseudonyms prevent ordinary observers from easily linking sessions. The TA privately stores the mapping from pseudonyms to real identities and can resolve it only through an authorized tracing process.
</details>

<details>
<summary>143. How does your system provide non-repudiation?</summary>

RSA-PSS signatures provide evidence that the corresponding private key signed a message. Strong non-repudiation also requires secure key control, trustworthy registration, audit records, and a process for key compromise.
</details>

<details>
<summary>144. What happens if the Trusted Authority is compromised?</summary>

The trust model is seriously affected because the TA can issue credentials and access identity mappings. Its signing keys and database must be strongly protected, access-controlled, audited, and recoverable through a key-rotation and re-registration process.
</details>

<details>
<summary>145. What happens if a device's private key is stolen?</summary>

The attacker may impersonate the device until revocation takes effect. The TA must revoke its credential, gateways must invalidate cached copies, and the device must be re-registered with new keys.
</details>

<details>
<summary>146. How does your system detect message modification?</summary>

RSA-PSS verification detects changes to signed handshake messages. AES-GCM tag verification detects changes to encrypted data messages.
</details>

<details>
<summary>147. Explain your OMNeT++ architecture.</summary>

IoTDevice models constrained devices and the handshake; HomeGateway validates sessions and manages the cache and revocation list; TrustedAuthority models registration, tracing, and revocation; Medium models the shared radio; Attacker models forgery, replay, modification, and rogue-gateway behavior.
</details>

<details>
<summary>148. Does your simulation perform actual cryptographic operations?</summary>

No. It models cryptographic outcomes through validity flags and uses assumed CPU service times. It does not execute real RSA-PSS, ECDH, HKDF, or AES-GCM operations. The reported delays are modeled estimates, not hardware measurements.
</details>

<details>
<summary>149. Explain your performance results.</summary>

For 20 devices with per-session credentials, the simulation reports a mean authentication delay of 26.11 ms and 1,608 device-side bytes per session. With short-lived credentials, the figures are 25.39 ms and 1,118 bytes. These are model results based on assumed CPU costs.
</details>

<details>
<summary>150. What are the limitations of your project?</summary>

The simulation models rather than executes cryptography, uses assumed CPU times, and simplifies the radio network. The design also depends on secure key management and a trusted TA. Real implementation, hardware benchmarking, and a more realistic network model are future work.
</details>

<details>
<summary>151. What makes your project different from existing solutions?</summary>

The proposal combines rotating pseudonymous credentials, gateway-side credential caching, and authorized identity tracing, then evaluates the privacy/performance trade-off between per-session pseudonyms and short-lived credential reuse in a smart-home scenario.
</details>

<details>
<summary>152. What would you improve in the future?</summary>

Integrate real cryptographic operations, benchmark on target hardware, improve the network model, strengthen key management and revocation, test larger deployments, and perform formal security analysis.
</details>

---

# Final presentation reminders

1. **Say four messages, not three.** The current README defines M1–M4. The simulation also has a separate REQ packet before M1.
2. **Do not claim the simulation runs real cryptography.** It models validity outcomes and assumed processing times.
3. **Do not call 26.11 ms a real-device measurement.** It is the modeled mean delay for the 20-device, perSession configuration.
4. **Explain the caching trade-off.** Short-lived credentials reduce modeled bytes and delay, but sessions using the same cache tag can be linked during that credential's validity.
5. **Do not claim perfect anonymity.** IP/MAC identifiers, packet timing, sizes, and traffic patterns can still enable correlation.
6. **Do not claim guaranteed non-repudiation from signatures alone.** Key protection, identity binding, and audit procedures are also needed.
7. **Do not claim forward secrecy without qualification.** Ephemeral ECDH can support it only if the implementation uses fresh ephemeral keys, authenticates the exchange, and securely erases ephemeral secrets.
8. **Know the difference between the proposal and the simulation.** The report describes the cryptographic protocol; the current OMNeT++ code models its message flow and outcomes.

## Repository files to review before presenting

- `README.md` — protocol design, algorithms, security analysis, and cost analysis.
- `simulation/README.md` — simulation architecture, experiments, assumptions, and limitations.
- `simulation/Common.h` — modeled cryptographic service-time assumptions.
- `simulation/IoTDevice.cc` — device-side protocol state machine.
- `simulation/HomeGateway.cc` — gateway checks, cache, and session handling.
- `simulation/TrustedAuthority.cc` — credential issuance, tracing, and revocation.
- `simulation/Attacker.cc` — attacker roles.
- `results/simulation/summary.md` — reported experiment results.
