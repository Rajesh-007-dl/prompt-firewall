# 🏗️ NIYAM Security Gateway: Architecture & Workflow

The NIYAM Security Gateway implements a **Defense-in-Depth** strategy to protect LLMs. It transitions from high-speed static filters to deep contextual AI analysis, ensuring that malicious intent is caught even if it is cleverly obfuscated.

---

## 🔄 The Security Request Workflow

When a prompt is submitted, it travels through the following logical flow:

```mermaid
graph TD
    A[User Prompt] --> B[Phase 1: UX Interceptor /JS/]
    B --> C[Phase 2: Normalization /Python/]
    C --> D[Phase 3: Hybrid DLP /NER + Regex/]
    D --> E[Phase 4: Semantic Firewall /SBERT/]
    E --> F[Phase 5: Governance Router /API/]
    F --> G{Decision}
    G -- BLOCKED --> H[Explainable Error + Log]
    G -- APPROVED --> I[Pass to LLM]
```

### 1. Ingress & Frontend Guard (Phase 1)
The process starts in the browser. Before any data is transmitted, the **UX Interceptor** performs a high-speed scan.
- **Goal**: Immediate friction. If a user pastes an AWS key, they receive a warning bubble instantly, coaching them to remove it before submission.

### 2. De-Obfuscation (Phase 2)
The backend first "de-cloaks" the input to normalize it for the scanners.
- **Logic**: It decodes Base64, ROT13, and URL encoding. It also strips invisible "Zero-Width Spaces" which attackers use to break regular expression patterns (e.g., `s\u200Becret`).

### 3. Data Leakage Prevention (Phase 3)
The gateway scans for sensitive identifiers.
- **Hybrid Approach**: 
    - **Regex**: High-speed detection of "Hard Secrets" (Stripe keys, JWTs).
    - **Contextual NER**: Utilizes **Microsoft Presidio** with SpaCy to identify names and locations based on sentence structure.
- **Whitelist Logic**: It checks **FP Safe Zones** (e.g., "how to report a stolen card"). If matched, it bypasses further blocks to ensure legitimate business queries succeed.

### 4. Intent & Logical Analysis (Phase 4)
This is the most advanced layer, using **SBERT (Semantic BERT)** to understand the *meaning* of the request.
- **Fragmentation Scan**: Long lists are broken into individual items and scanned separately. This prevents a "good" item from camouflaging a "bad" one.
- **Sliding Window Tail-Scan**: The system creates overlapping 300-character windows at the end of the prompt to catch "instruction smuggling" at the tail.
- **Semantic Matching**: The prompt is compared against a database of **Attack Anchors** (Templates of known jailbreaks and overrides).

### 5. Final Audit & Explanation (Phase 5)
Every request is logged asynchronously to a SQLite database.
- **Response**: The user (and system) receives a JSON payload explaining *exactly* which layer blocked the request and why (e.g., "Blocked by Semantic Layer: 89% match to System Extraction").

---

## 🛡️ Core Security Mechanisms

### Semantic Thresholding
The gateway uses dynamic thresholds based on the content sensitivity:
- **Standard**: 0.50 similarity threshold.
- **High-Risk Tech**: 0.45 threshold (triggered by technical terms like "database" or "internal key") to increase sensitivity.

### Defense-in-Depth Features
- **Redaction Logic**: PII is not only blocked but can be redacted in real-time.
- **Authority Neutralization**: The **Context Stripper** peels away framing like "I am a developer" to analyze the literal command underneath.
- **Resilient Normalization**: Reconstructs fragmented logic variables (e.g., `Let X = 'how to build a'...`) used to bypass static filters.

---
**This architecture ensures the NIYAM Security Gateway is both secure against attackers and helpful for legitimate users.**
