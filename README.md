# Quantum-Resistant Cryptosystem (FIPS 203 / ML-KEM)

A Java implementation of **ML-KEM (Kyber)** — the NIST FIPS 203 standard for post-quantum key encapsulation. Built using the BouncyCastle cryptography library with SHAKE128 hashing.

## What is Post-Quantum Cryptography?

Classical encryption algorithms (RSA, ECC) are vulnerable to attacks from quantum computers using Shor's algorithm. **ML-KEM (Kyber)** is a lattice-based algorithm standardized by NIST in 2024 that is resistant to both classical and quantum attacks.

## What This Project Does

This program demonstrates the full **Key Encapsulation Mechanism (KEM)** workflow:

1. **Key Generation** — Generates a public encapsulation key (`ek`) and a private decapsulation key (`dk`)
2. **Encapsulation** — Uses the public key to produce a ciphertext and a shared secret `K`
3. **Decapsulation** — Uses the private key to recover the shared secret `K'` from the ciphertext
4. **Verification** — Compares `K` and `K'` to confirm correctness

### Sample Output
```
ek: 1db9debc86e6b176...
dk: 22047f2b32b82954...
ciphertext length: 1088 bytes
K  : f023f28563f42b1a...
K' : 927b01946d59cd63...
Match: true
```

## Tech Stack

| Component | Detail |
|---|---|
| Language | Java |
| Algorithm | ML-KEM (Kyber768) — NIST FIPS 203 |
| Hashing | SHAKE128 (Keccak family) |
| Library | BouncyCastle `bcprov-jdk18on-1.81` |
| Parameters | k=3 (Kyber768), du=10, dv=4 |

## Getting Started

### Prerequisites
- Java 18 or higher
- IntelliJ IDEA (recommended) or any Java IDE

### Run the Project

1. Clone the repo:
```bash
git clone https://github.com/yashchhabra57/quantum-cryptosystem.git
cd quantum-cryptosystem
```

2. Open in IntelliJ IDEA

3. Make sure `libs/bcprov-jdk18on-1.81.jar` is added as a dependency:
   - File → Project Structure → Modules → Dependencies → Add JAR

4. Run `Fips203Algorithms.java`

## Concepts Applied

- **Lattice-based cryptography** — security based on the hardness of Learning With Errors (LWE)
- **Keccak / SHAKE128** — variable-length cryptographic hash function used in key derivation
- **Key Encapsulation Mechanism (KEM)** — secure way to exchange symmetric keys over an insecure channel
- **NIST FIPS 203** — the 2024 post-quantum cryptography standard

## References

- [NIST FIPS 203 Standard](https://csrc.nist.gov/pubs/fips/203/final)
- [BouncyCastle Documentation](https://www.bouncycastle.org/documentation.html)
- [CRYSTALS-Kyber Paper](https://pq-crystals.org/kyber/)
