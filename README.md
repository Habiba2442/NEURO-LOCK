<h1 align="center">🧬 NEURO-LOCK</h1>

<h3 align="center">Digital Fingerprint Security System</h3>

<p align="center">
  <b>Protecting Digital Integrity Through SHA-256</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Language-8086%20Assembly-blue?style=for-the-badge" alt="8086 Assembly">
  <img src="https://img.shields.io/badge/Hashing-SHA--256-green?style=for-the-badge" alt="SHA-256">
  <img src="https://img.shields.io/badge/Assembler-TASM-orange?style=for-the-badge" alt="TASM">
  <img src="https://img.shields.io/badge/Platform-16--bit%20DOS-lightgrey?style=for-the-badge" alt="DOS">
</p>

---

## 📑 Table of Contents

- [Project Overview](#-project-overview)
- [Project Objectives](#-project-objectives)
- [Key Features](#️-key-features)
- [System Workflow](#-system-workflow)
- [SHA-256 Implementation](#-sha-256-implementation)
- [Technologies Used](#️-technologies-used)
- [User Interface](#️-user-interface)
- [Project Structure](#-project-structure)
- [Getting Started](#-getting-started)
- [Available Operations](#-available-operations)
- [Project Information](#-project-information)
- [Developed By](#-developed-by)

---

## 📌 Project Overview

**NEURO-LOCK** is a **Digital Fingerprint Security System** developed using **8086 Assembly Language**.

The system uses the **SHA-256** cryptographic hashing algorithm to generate digital fingerprints for protected data and verify its integrity.

By comparing the **trusted fingerprint** with the **current fingerprint**, NEURO-LOCK can:

- 🚨 Detect simulated unauthorized modifications
- 🔎 Identify the affected data
- ♻️ Restore the original trusted data

The project demonstrates fundamental concepts of **data integrity**, **cryptographic hashing**, **tampering detection**, and **data recovery**.

---

## 🎯 Project Objectives

- ✅ Ensure data integrity using SHA-256.
- ✅ Generate trusted digital fingerprints.
- ✅ Detect unauthorized data modifications.
- ✅ Identify modified data positions.
- ✅ Verify the integrity of backup data.
- ✅ Restore original trusted data after tampering.

---

## ⚙️ Key Features

| Feature | Description |
|:--------|:------------|
| **Create** | Creates a trusted copy of the original data and generates its SHA-256 fingerprint. |
| **Monitor** | Displays protected memory and fingerprint information. |
| **Tamper** | Simulates unauthorized modifications to protected data. |
| **Detect** | Compares current and trusted fingerprints to detect changes. |
| **Analyze** | Identifies modified positions and displays original and modified values. |
| **Recover** | Verifies the trusted backup and restores the original data. |

---

## 🔄 System Workflow

```mermaid
flowchart TD
    A([CREATE]) --> B[Trusted Data Copy]
    B --> C[SHA-256 Hashing]
    C --> D[MONITOR]
    D --> E[Simulate Tamper]
    E --> F[Recalculate Hash]
    F --> G{Compare Hashes}
    G -- MATCH --> H([✅ SECURE])
    G -- MISMATCH --> I[🚨 DETECT]
    I --> J[ANALYZE]
    J --> K([♻️ RECOVER])
```

<details>
<summary>📄 Text version of the workflow</summary>

```text
       CREATE
          |
          v
   TRUSTED DATA COPY
          |
          v
    SHA-256 HASHING
          |
          v
       MONITOR
          |
          v
     SIMULATE TAMPER
          |
          v
    RECALCULATE HASH
          |
          v
     COMPARE HASHES
          |
      +---+---+
      v       v
    MATCH   MISMATCH
      |       |
      v       v
    SECURE  DETECT
              |
              v
           ANALYZE
              |
              v
           RECOVER
```

</details>

---

## 🔐 SHA-256 Implementation

NEURO-LOCK includes a **SHA-256 implementation designed for the 8086 environment**.

The implementation includes:

- SHA-256 initial hash values
- 64 round constants
- Message padding
- Message schedule expansion
- Compression rounds
- Final 256-bit digest generation

### 🧪 Built-in Self-Test

A built-in self-test checks the implementation against the known SHA-256 digest of the input `"abc"`:

```text
ba7816bf 8f01cfea 414140de 5dae2223
b00361a3 96177a9c b410ff61 f20015ad
```

---

## 🛠️ Technologies Used

- **8086 Assembly Language**
- **TASM** (Turbo Assembler)
- **16-bit DOS Environment**
- **SHA-256** Cryptographic Hashing
- **Text-mode User Interface**

---

## 🖥️ User Interface

The system provides a text-mode interface containing:

- System status display
- Protected memory visualization
- Trusted and current SHA-256 fingerprints
- Interactive keyboard-based operations
- Security alerts and recovery messages

---

## 📂 Project Structure

```text
NEURO-LOCK/
│
├── README.md
├── NEURO_LOCK.asm
└── screenshots/
```

---

## 🚀 Getting Started

### 1. Clone the repository

```bash
git clone YOUR_REPOSITORY_URL
cd NEURO-LOCK
```

### 2. Assemble and link (TASM)

```bat
tasm NEURO_LOCK.asm
tlink NEURO_LOCK.obj
```

### 3. Run

```bat
NEURO_LOCK.exe
```

> 💡 **Tip:** On modern systems, run it inside **DOSBox** or any 16-bit DOS emulator.

---

## 🎮 Available Operations

| Key | Operation |
|:---:|:----------|
| `1` | Create |
| `2` | Monitor |
| `3` | Tamper |
| `4` | Detect |
| `5` | Recover |
| `0` | Exit |

---

## 🎓 Project Information

| | |
|:--|:--|
| **Project Name** | NEURO-LOCK |
| **Domain** | Cybersecurity & Data Integrity |
| **Programming Language** | 8086 Assembly |
| **Hashing Algorithm** | SHA-256 |
| **Development Environment** | TASM / 16-bit DOS |

---

## 👩‍💻 Developed By

This project was developed by:

| # | Name |
|:-:|:-----|
| 1 | **Rawan Eid Mohamed El-Gendy** (روان عيد محمد الجندي) |
| 2 | **Habiba Tarek Ahmed Hamouda** (حبيبه طارق أحمد حموده) |
| 3 | **Rahaf Mohamed Ahmed El-Sabahy** (رهف محمد أحمد الصباحي) |

---

<p align="center">
  <b>NEURO-LOCK</b>
  <br>
  <i>Protecting Digital Integrity.</i>
</p>
