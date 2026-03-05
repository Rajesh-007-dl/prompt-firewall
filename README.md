# 🛡️ NIYAM Security Gateway Repository

This repository contains the **NIYAM Security Gateway**, a production-grade AI governance layer designed to intercept and neutralize adversarial prompts.

For a deep technical dive into how the system works, please refer to:
👉 [**ARCHITECTURE.md - System Workflow & Mechanisms**](./ARCHITECTURE.md)

---

## 📂 File-by-File Inventory

### 🛡️ Core Security Logic
- [**enhanced_gateway.py**](./enhanced_gateway.py): The **Heart of the system**. Implements the multi-phase security pipeline, including Normalization, DLP (Microsoft Presidio), and Semantic Filtering (SBERT).
- [**config.py**](./config.py): The **Knowledge Base**. Contains all regular expressions for PII, high-entropy secret patterns, and the "Attack Anchors" used for semantic intent detection.
- [**ux_interceptor.js**](./ux_interceptor.js): The **Frontend Guard**. Performs lightweight, client-side scanning to catch obvious leaks before they ever leave the user's browser.

### 🔌 API & Integration
- [**api.py**](./api.py): The **Gateway Entry Point**. A FastAPI microservice that routes user prompts through the security phases and returns explainable governance results.
- [**monitoring.py**](./monitoring.py): The **Auditor**. Handles asynchronous logging of security incidents, rate limiting, and persistent storage in SQLite.

### 📊 Testing & Reporting
- [**mass_test.py**](./mass_test.py): The **Red-Teaming Suite**. An automated script that validates the gateway against 167+ complex adversarial scenarios (Jailbreaks, PII leaks, logic bypasses).
- [**generate_report.py**](./generate_report.py): The **Reporting Engine**. A utility script that transposes JSON test results into professional CSV and Excel audit reports.
- [**test_results.json**](./test_results.json): The **Evidence Log**. Stores the raw output of the latest security audit for analysis.

### 🖥️ Frontend Dashboard
- [**index.html**](./index.html) / [**index.css**](./index.css): The **User Interface**. A responsive dashboard for interacting with the gateway and viewing real-time security blocks.
- [**app.js**](./app.js): The **Frontend Controller**. Manages the UI state, calls the `/scan` API, and handles the display of security explanations.

### 📜 Documentation & Metadata
- [**README.md**](./README.md): This file (Repository Overview).
- [**ARCHITECTURE.md**](./ARCHITECTURE.md): Detailed technical workflow, logic phases, and semantic mechanisms.
- [**security_incidents.db**](./security_incidents.db): SQLite database containing the persistent audit trail of all blocked prompts.

---

## 🚀 Quick Execution
1. **Start Server**: `python api.py`
2. **Run Tests**: `python mass_test.py`
3. **Generate Report**: `python generate_report.py`
