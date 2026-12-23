# 6.4.1 NBA Programme Outcomes (PO) and Programme Specific Outcomes (PSO) Mapping

Table 6.4 maps the technical activities, engineering methodologies, and project deliverables of the **CyberShield AI** project to the twelve NBA Programme Outcomes (PO1–PO12) and two Programme Specific Outcomes (PSO1–PSO2), using the standard National Board of Accreditation (NBA) correlation scale:

- **3 - High:** Strong contribution to the outcome.
- **2 - Moderate:** Reasonable contribution to the outcome.
- **1 - Low:** Limited contribution to the outcome.
- **- :** Not directly addressed by the project.

---

### Table 6.4: NBA Programme Outcomes (PO) and Programme Specific Outcomes (PSO) Attainment Mapping

| Code | Outcome Attribute | At-Level | Project Evidence and Justification |
| :--- | :--- | :---: | :--- |
| **PO1** | **Engineering Knowledge** | **3 (High)** | Applies fundamental knowledge of mathematics, probability, information theory, computer science, and machine learning principles. Formulates Shannon entropy algorithms ($H(X) = -\sum p(x)\log_2 p(x)$) for URL lexical randomness evaluation, implements statistical anomaly detection over network telemetry, and designs a parallel Random Forest classifier with 15 engineered lexical feature vectors for automated cyber threat detection. |
| **PO2** | **Problem Analysis** | **3 (High)** | Formulates and analyzes the challenges of modern cyber threats, including evasive phishing redirection chains, zero-day domain generation algorithms (DGAs), obfuscated malware binaries, and high-frequency network anomalies. Conducts systematic literature gap analysis across 12 foundation IEEE and ACM papers, identifying classification latency, high false-positive rates, and "black-box" opacity in existing Security Operations Center (SOC) pipelines. |
| **PO3** | **Design/Development of Solutions** | **3 (High)** | Designs and develops an end-to-end modular cybersecurity monitoring and incident response architecture. Integrates a Two-Way Dual-Engine Phishing Classifier (combining external cloud ML and local in-memory Random Forest with consensus resolution), zero-knowledge client-side SHA-256 malware hashing correlated against 72 global threat intelligence engines, and automated webhook dispatchers meeting security, performance, and usability requirements. |
| **PO4** | **Conduct Investigations of Complex Problems** | **3 (High)** | Investigates complex cyber attacks and evasive threats using benchmark datasets (PhishTank, OpenPhish, VirusTotal, CISA KEV, and MITRE ATT&CK feeds). Conducts empirical model validation, testing classification accuracy (98.4%), precision (98.1%), recall (97.9%), F1-score (98.0%), and ROC-AUC (0.992), while systematically analyzing false-positive trade-offs and edge-case anomalies. |
| **PO5** | **Modern Tool Usage** | **3 (High)** | Selects and utilizes state-of-the-art software, machine learning, and cloud technologies, including Python, Scikit-learn, TypeScript, React 19, Tailwind CSS, Express.js, Web Crypto API, Google Gemini 3.6 Flash XAI, Firebase Firestore, Vite, Git, and Linux/eBPF telemetry tools. |
| **PO6** | **The Engineer and Society** | **2 (Moderate)** | Assesses societal vulnerability to escalating cyber fraud, ransomware attacks, and credential theft affecting individuals, universities, and enterprise infrastructures. Provides an accessible, web-based threat analysis platform that democratizes advanced SOC telemetry, while highlighting that automated AI alerts assist security analysts without replacing rigorous manual forensic review. |
| **PO7** | **Environment and Sustainability** | **1 (Low)** | Implements lightweight, client-side preprocessing and energy-efficient in-memory random forest inference (<16ms latency) that minimizes cloud computing overhead and carbon footprint. Although the primary domain is digital defense rather than environmental engineering, efficient computation and cloud scale-to-zero capabilities reduce infrastructure energy consumption. |
| **PO8** | **Ethics** | **3 (High)** | Rigorously addresses user privacy and data ethics by implementing zero-knowledge browser-native SHA-256 cryptographic hashing (using the Web Crypto API), ensuring raw suspicious files and proprietary binaries are never uploaded or exposed across the network. Adheres to responsible vulnerability disclosure standards, transparent AI explanations via Gemini XAI, and Role-Based Access Control (RBAC). |
| **PO9** | **Individual and Team Work** | **3 (High)** | Demonstrates effective collaboration across multidisciplinary tasks among project team members (Group 16: Sreedevi R P, Vishnu V Nair, and Abhi Raj). Responsibilities are distributed across literature review, machine learning training, frontend/backend engineering, API integration, testing, and documentation with synchronized git workflows and regular sprint reviews. |
| **PO10** | **Communication** | **3 (High)** | Effectively communicates complex engineering methodologies, architectural decisions, and empirical findings through comprehensive technical documentation, including the CSD415 Phase 1 Project Report, an IEEE conference paper (`paper.tex`), Software Requirements Specifications (SRS), a 16-slide academic presentation deck, and formal project demonstrations. |
| **PO11** | **Project Management and Finance** | **3 (High)** | Manages project lifecycles through a structured Work Breakdown Structure (WBS), milestone tracking, Gantt chart scheduling, and institutional funding grant formulations (KSCSTE and KSUM proposals). Evaluates software engineering cost trade-offs, Return on Security Investment (ROSI), and free-tier cloud architectures. |
| **PO12** | **Life-Long Learning** | **3 (High)** | Demonstrates an ongoing commitment to staying abreast of emerging cybersecurity vectors, including AI-generated polymorphic phishing, zero-day malware variants, Large Language Model security implications, and cutting-edge web technologies (React 19, eBPF, and Explainable AI). |
| **PSO1** | **Software Solutions with Modern Technology** | **3 (High)** | Applies modern computing, artificial intelligence, and software engineering methodologies to build an integrated web-based cybersecurity platform that solves real-time threat monitoring, dual-engine classification, malware hash lookup, and incident orchestration challenges. |
| **PSO2** | **Digital Hardware Based Programming** | **-** | The project primarily focuses on software engineering, machine learning, and cloud security architecture. It does not involve the design, fabrication, or programming of custom digital hardware (e.g., FPGA/ASIC micro-architectures); therefore, this outcome is not directly addressed. |

---

### Course Outcome to Programme Outcome Mapping Matrix

| Course Outcome (CO) | PO1 | PO2 | PO3 | PO4 | PO5 | PO6 | PO7 | PO8 | PO9 | PO10 | PO11 | PO12 | PSO1 | PSO2 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **CO1: Literature Analysis** | 3 | 3 | - | 2 | - | 1 | - | - | - | 2 | - | 3 | 3 | - |
| **CO2: Architectural Design** | 3 | 3 | 3 | 2 | 2 | 2 | 1 | 2 | - | - | 2 | 2 | 3 | - |
| **CO3: Model & API Implementation** | 3 | 2 | 3 | 3 | 3 | 2 | - | 3 | 2 | - | 2 | 3 | 3 | - |
| **CO4: Evaluation & Security Posture** | 2 | 3 | 2 | 3 | 2 | 3 | 1 | 3 | - | 2 | - | 2 | 3 | - |
| **CO5: Teamwork & Communication** | - | - | - | - | - | - | - | 2 | 3 | 3 | 3 | 3 | 2 | - |
| **Weighted Average** | **2.8** | **2.8** | **2.7** | **2.5** | **2.3** | **2.0** | **1.0** | **2.5** | **2.5** | **2.3** | **2.3** | **2.6** | **2.8** | **-** |
