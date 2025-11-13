# Quantum-Ready Cryptography Scanner (QScan)

This project helps organizations and individuals discover and assess which SSL/TLS certificates and SSH keys in their systems are vulnerable to future quantum computer attacks. 
The tool provides easy automation to scan public web servers and local SSH keys, generates risk reports, and offers recommendations on migration to post-quantum cryptographic algorithms.

***

## Features

- **Scan public sites for SSL/TLS certificate vulnerabilities**
- **Discover quantum-vulnerable SSH keys**
- **Summarize findings and risk levels**
- **Practical recommendations based on NIST PQC standards**
- **Works via either Bash or Python script (choose one)**

***

## Requirements

- Kali Linux, Ubuntu, or any modern Linux (for Bash script)
- `openssl` and `ssh-keygen` installed (usually default on Linux)

***

## Usage

### Clone this repository

```bash
git clone https://github.com/YOUR-USERNAME/quantum-ready-crypto-scanner.git
cd quantum-ready-crypto-scanner
```

### Prepare a `domains.txt` file

Create a file named `domains.txt` listing each website (one per line) you want to scan, for example:

```
google.com
github.com
example.com
```
If `domains.txt` is missing, the scripts default to a few sample domains.

***

### Run the Bash Script

```bash
chmod +x pqc_scanner.sh
./pqc_scanner.sh
```
> The scan report will appear in the `reports/` directory.

***

### Run the Python Script

```bash
python3 pqc_scanner.py
```
> The scan report will be saved as a timestamped `.txt` file.

***

## Example Output

```
Checking: google.com
  Algorithm: Public Key Algorithm: id-ecPublicKey
  Key Size: Public-Key: (256 bit)
  Signature: Signature Algorithm: ecdsa-with-SHA256
  [!] VULNERABLE: ECDSA
...

SSL Certificate Summary:
  Total scanned: 3
  Quantum-vulnerable: 3

SSH Key Summary:
  Total scanned: 2
  Quantum-vulnerable: 2

SCAN RESULTS:
  SSL Certificates: 3 scanned, 3 vulnerable
  SSH Keys: 2 scanned, 2 vulnerable
  TOTAL VULNERABLE ASSETS: 5
```

***

## Recommendations & Next Steps

- **Start planning migration to post-quantum algorithms:**  
  - CRYSTALS-Kyber (FIPS 203)
  - CRYSTALS-Dilithium (FIPS 204)
  - SPHINCS+ (FIPS 205)
- **Remove or upgrade quantum-vulnerable keys**
- **Repeat scans regularly as systems and cryptography standards evolve**

***

## Safety & Privacy

- The scripts do not store or reveal any private keys or sensitive credentials.
- Only certificate metadata and public key types are saved; actual keys are not copied or shared.
- Do not upload `reports/` or real scan results containing organization-sensitive asset names to public repositories.

***


## References

- [NIST Post-Quantum Cryptography Project](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [CRYSTALS-Kyber and Dilithium Standards](https://nvlpubs.nist.gov/)
- [IBM Quantum-Safe Cryptography](https://research.ibm.com/blog/quantum-safe-cryptography)

***

**Ready to future-proof your cryptography? Run a scan and get recommendations today!**

***

