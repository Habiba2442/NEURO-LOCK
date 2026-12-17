🧬 NEURO-LOCK

Digital DNA Security System

📌 Project Overview

NEURO-LOCK is a Digital DNA Security System developed using 8086 Assembly Language. It aims to protect critical program data by creating digital fingerprints and continuously monitoring data integrity.

The system uses the SHA-256 hashing algorithm to generate digital fingerprints, allowing it to detect unauthorized modifications by comparing the current data hash with its trusted baseline hash.

When tampering is detected, the system identifies the affected data, analyzes the modification, records the incident, and restores the original trusted data.

🎯 Project Objectives

- Protect critical data against unauthorized modifications.
- Ensure data integrity using SHA-256 hashing.
- Detect and identify potential tampering.
- Analyze and log detected security incidents.
- Restore trusted original data after modification.

⚙️ Key Features

- Create: Generate an initial trusted digital fingerprint.
- Monitor: Check the integrity of protected data.
- Detect: Identify unauthorized modifications.
- Analyze: Identify and analyze affected data.
- Block: Prevent unauthorized changes where supported.
- Recover: Restore original trusted data.

🛠️ Technologies Used

- 8086 Assembly Language
- EMU8086
- SHA-256 Hashing Algorithm

🔄 System Workflow

1. Create a trusted baseline for the protected data.
2. Generate its SHA-256 hash.
3. Monitor the protected data for changes.
4. Recalculate and compare the current hash with the baseline.
5. Detect and analyze any mismatch.
6. Record the detected incident.
7. Restore the original trusted data when tampering is confirmed.

🚀 Getting Started

1. Clone or download this repository.
2. Open the project using EMU8086.
3. Load the Assembly source file.
4. Compile and run the program.
5. Follow the on-screen instructions.

📂 Project Structure

NEURO-LOCK/
│
├── README.md
├── project.asm
└── ...

🎓 Academic Project

This project was developed for academic purposes to demonstrate digital data integrity, tampering detection, and recovery concepts using 8086 Assembly Language.

---

NEURO-LOCK – Protecting Digital Integrity.
