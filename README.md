🧬 NEURO-LOCK

Digital DNA Security System

<p align="center">
  <b>Protecting Digital Integrity Through SHA-256</b>
</p>---

** Project Overview

NEURO-LOCK is a Digital Fingerprint Security System developed using 8086 Assembly Language.

The system uses the SHA-256 cryptographic hashing algorithm to generate digital fingerprints for protected data and verify its integrity.

By comparing the trusted fingerprint with the current fingerprint, NEURO-LOCK can detect simulated unauthorized modifications, identify affected data, and restore the original trusted data.

The project demonstrates fundamental concepts of data integrity, cryptographic hashing, tampering detection, and data recovery.

** Project Objectives

- Ensure data integrity using SHA-256.
- Generate trusted digital fingerprints.
- Detect unauthorized data modifications.
- Identify modified data positions.
- Verify the integrity of backup data.
- Restore original trusted data after tampering.

** Key Features

Feature| Description
Create| Creates a trusted copy of the original data and generates its SHA-256 fingerprint.
Monitor| Displays protected memory and fingerprint information.
Tamper| Simulates unauthorized modifications to protected data.
Detect| Compares current and trusted fingerprints to detect changes.
Analyze| Identifies modified positions and displays original and modified values.
Recover| Verifies the trusted backup and restores the original data.

** System Workflow

       CREATE
          |
          ▼
   TRUSTED DATA COPY
          |
          ▼
    SHA-256 HASHING
          |
          ▼
       MONITOR
          |
          ▼
     SIMULATE TAMPER
          |
          ▼
    RECALCULATE HASH
          |
          ▼
     COMPARE HASHES
          |
      ┌───┴───┐
      ▼       ▼
    MATCH   MISMATCH
      |       |
      ▼       ▼
    SECURE  DETECT
              |
              ▼
           ANALYZE
              |
              ▼
           RECOVER

** SHA-256 Implementation

NEURO-LOCK includes a SHA-256 implementation designed for the 8086 environment.

The implementation includes:

- SHA-256 initial hash values.
- 64 round constants.
- Message padding.
- Message schedule expansion.
- Compression rounds.
- Final 256-bit digest generation.

A built-in self-test checks the SHA-256 implementation against the known digest of the input ""abc"".

** Technologies Used

- 8086 Assembly Language
- TASM (Turbo Assembler)
- 16-bit DOS Environment
- SHA-256 Cryptographic Hashing
- Text-mode User Interface

** User Interface

The system provides a text-mode interface containing:

- System status display.
- Protected memory visualization.
- Trusted and current SHA-256 fingerprints.
- Interactive keyboard-based operations.
- Security alerts and recovery messages.

** Project Structure

NEURO-LOCK/
│
├── README.md
├── NEURO_LOCK.asm
└── screenshots/

** Getting Started

1. Clone the repository:
   
   git clone YOUR_REPOSITORY_URL

2. Open the Assembly source file in a compatible TASM environment.

3. Assemble and run the program in a 16-bit DOS environment.

4. Use the keyboard to interact with the system.

** Available Operations

Key| Operation
1| Create
2| Monitor
3| Tamper
4| Detect
5| Recover
0| Exit

** Project Information

- Project Name: NEURO-LOCK
- Domain: Cybersecurity & Data Integrity
- Programming Language: 8086 Assembly
- Hashing Algorithm: SHA-256
- Development Environment: TASM / 16-bit DOS

---

<p align="center">
  <b>NEURO-LOCK</b>
  <br>
  <i>Protecting Digital Integrity.</i>
</p>
