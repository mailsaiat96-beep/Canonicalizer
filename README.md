# Canonicalizer: Input Validation Middleware for Web Services

**Canonicalizer** is a deterministic, rule-based cybersecurity input validation middleware layer built with Python 3.12 and FastAPI. It inspects incoming HTTP traffic (URL paths, query parameters, and JSON/form request bodies) to detect and block Unicode homoglyph impersonation, bidirectional (Bidi) overrides, mixed-script token evasions, NFKC normalization collisions, nested encodings, and overlong UTF-8 exploit sequences.

---

## 1. System Architecture

The middleware operates on a zero-trust principle: raw inputs are canonicalized, normalized with change tracking, inspected through four specialized deterministic detectors, and filtered through context-aware field policies.

```mermaid
flowchart TD
    Req["Incoming HTTP Request (Path, Query, JSON/Form Body)"] --> Ext["Parameter & Body Extraction"]
    Ext --> Step1["1. Raw Encoding Inspection (detectors/encoding.py)"]
    Step1 --> Step2["2. Iterative Canonicalizer (canonicalize.py)"]
    Step2 --> Step3["3. NFKC Normalization & Mutation Tracking (normalize.py)"]
    Step3 --> Det["Deterministic Inspection Pipeline"]

    subgraph Detectors ["Deterministic Detectors"]
        D1["Encoding Detector<br/>(Overlong %C0%AF, Invalid Bytes)"]
        D2["Invisible & Bidi Detector<br/>(Trojan Source U+202E, ZWSP)"]
        D3["Mixed-Script Detector<br/>(Token-level UAX #24 Scripts)"]
        D4["Confusables Detector<br/>(UTS #39 Skeleton vs Protected List)"]
    end

    Det --> D1
    Det --> D2
    Det --> D3
    Det --> D4

    D1 --> Findings["Collected Structured Findings"]
    D2 --> Findings
    D3 --> Findings
    D4 --> Findings

    Findings --> Policy["Policy Engine (policy.py)<br/>[username | url | free_text | email]"]

    Policy --> Dec{Decision}
    Dec -- "BLOCK" --> HTTP400["HTTP 400 Bad Request<br/>(JSON Audit Trail & Reason)"]
    Dec -- "FLAG" --> LogWarn["Log Warning & request.state.guard_findings"] --> App["Downstream Route Handler"]
    Dec -- "ALLOW" --> App
```

---

## 2. Core Modules & Viva Technical Defense

### A. Iterative Canonicalizer (`guard/canonicalize.py`)
* **Threat Model:** Adversaries use layered encoding (e.g., double URL-encoding `%252F` $\rightarrow$ `%2F` $\rightarrow$ `/` or mixed URL/HTML entities `%26lt%3B` $\rightarrow$ `&lt;` $\rightarrow$ `<`) to bypass naive regex and WAF filters.
* **Mechanism:** Repeatedly applies URL percent-decoding and HTML entity unescaping until reaching a fixed point (or `max_depth=3`).
* **Enforcement Rule:** If more than 1 decode layer is required to stabilize the input, or if mutations persist beyond depth 3, a `NESTED_ENCODING` finding is raised.

### B. NFKC Normalization & Mutation Tracker (`guard/normalize.py`)
* **Threat Model:** Compatibility decomposition (NFKC) collapses visual variants into standard ASCII characters. For example:
  * Fullwidth angle brackets `＜` (`U+FF1C`) and `＞` (`U+FF1E`) mutate into dangerous ASCII `<` and `>`.
  * Circled letters like `ⓐ` (`U+24D0`) mutate into `a`.
  * Mathematical bold letters like `𝐚` (`U+1D41A`) mutate into `a`.
* **Mechanism:** Runs `unicodedata.normalize('NFKC', text)` while maintaining character-level tracking. If any character changes into an ASCII syntax character (`< > / \ ; & | `), it is flagged as `NFKC_MUTATION` with `HIGH` severity.

### C. Overlong & Invalid UTF-8 Detector (`guard/detectors/encoding.py`)
* **Threat Model:** In RFC 3629 UTF-8, characters must be encoded using the shortest valid sequence:
  * Overlong 2-byte: `0xC0 0xAF` (`%C0%AF`) represents ASCII `/` (`0x2F`).
  * Overlong null byte: `0xC0 0x80` (`%C0%80`) represents `\0` (`U+0000`).
  * Overlong 3-byte: `0xE0 0x80 0xAF` represents `/`.
* **Mechanism:** Scans both raw byte sequences and percent-encoded `%XX` byte tokens against RFC 3629 boundary tables. Disallowed leading bytes (`0xF5..0xFF`) and UTF-16 surrogates (`0xED 0xA0..0xBF`) are flagged as `CRITICAL` or `HIGH`.

### D. Invisible Characters & Bidi Controls (`guard/detectors/invisible.py`)
* **Threat Model:**
  * **Trojan Source (CVE-2021-42574):** Attackers insert `U+202E` (Right-to-Left Override) to spoof file extensions or invert tokens (e.g., `image\u202Egnp.bat` visually displays as `imagebat.png`).
  * **Zero-Width Evasion:** Attackers inject `U+200B` (Zero-Width Space) or `U+FEFF` (BOM) into strings like `ad\u200Bmin` to defeat keyword string equality.
* **Mechanism:** Identifies explicit Bidi control codepoints (`U+202A..U+202E`, `U+2066..U+2069`), zero-width separators, and Unicode categories `Cf` (Format), `Zl` (Line separator), and `Zp` (Paragraph separator).

### E. Mixed-Script Token Detector (`guard/detectors/script_mix.py`)
* **Threat Model:** Mixing alphabets within a single token (e.g. Cyrillic `а` in `pаypal` or Greek `ο` in `micrοsoft`).
* **Mechanism:** Employs the `regex` module with Unicode UAX #24 script properties (`\p{Script=...}`).
* **False Positive Prevention:** Characters in the `Common` script (digits `0-9`, punctuation `-`, `_`, `.`) and `Inherited` script (accents/diacritics) do not count as foreign scripts. Japanese text mixing Kanji (`Han`) with Kana (`Hiragana`/`Katakana`) is permitted in natural writing.

### F. Confusable Homoglyphs & Skeleton Mapper (`guard/detectors/confusables.py`)
* **Threat Model:** Whole-script confusables where every letter is replaced by a visual lookalike (e.g., all-Cyrillic `rооt`).
* **Mechanism:** Computes a UTS #39-style skeleton transformation that decomposes compatibility characters and maps lookalike Cyrillic, Greek, fullwidth, and Cherokee characters to canonical Latin prototypes.
* **Protected Entities:** Compares the resulting skeleton against protected terms (`admin`, `root`, `paypal`, `google`, `bank`, `system`, etc.). If `skeleton(token) in protected_terms` but `token != protected_term`, a `CRITICAL` impersonation finding is issued. Includes an offline fallback lookup table.

### G. Context-Aware Policy Engine (`guard/policy.py`)
* **Field Policies:**
  * `username`: Strict perimeter. Mixed-script, confusable homoglyphs of protected terms, invisible spaces, and nested encodings are immediately **BLOCKED**.
  * `url`: Traversal, overlong UTF-8, and nested encodings are **BLOCKED**.
  * `free_text`: Legitimate multilingual sentences in Hindi, Tamil, Kannada, Arabic, Chinese, accented European names, and emoji are **ALLOWED** with zero false positives. Bidi override attacks (`U+202E`) and overlong UTF-8 remain **BLOCKED**.
  * Indic Joiners: Zero-Width Non-Joiner (`U+200C`) and Zero-Width Joiner (`U+200D`) adjacent to Indic or Semitic scripts are permitted in free text as legitimate orthographic ligatures.

### H. ASGI Middleware Adapter (`guard/middleware.py`)
* Inspects request path, query strings, and parses JSON/form bodies.
* Replays consumed body stream so downstream route handlers function transparently.
* Returns structured HTTP 400 Bad Request with an audit log of all offending findings.

---

## 3. Project Structure

```
Canonicalizer/
├── guard/
│   ├── __init__.py
│   ├── models.py            # Finding(type, severity, position, detail), Decision
│   ├── canonicalize.py      # Iterative URL/HTML decoding & nested depth tracker
│   ├── normalize.py         # NFKC normalization with fine-grained mutation tracking
│   ├── policy.py            # Context-aware policy engine (username, url, free_text)
│   ├── middleware.py        # High-performance ASGI request interception middleware
│   └── detectors/
│       ├── __init__.py
│       ├── encoding.py      # Overlong UTF-8, invalid sequences, surrogate halves
│       ├── invisible.py     # Zero-width spaces, Trojan Source Bidi overrides (U+202E)
│       ├── script_mix.py    # Token-level mixed script detection (UAX #24)
│       └── confusables.py   # UTS #39 skeleton matching against protected entities
├── demo_app/
│   ├── __init__.py
│   └── main.py              # Demo FastAPI app (/register, /login, /search, /redirect)
├── corpus/
│   ├── generate_corpus.py   # Labeled dataset generator (180 attacks, 180 benign)
│   ├── attacks.csv          # Labeled attack vectors across 6 categories
│   └── benign.csv           # Labeled benign inputs across 9 international categories
├── eval/
│   ├── run_eval.py          # Benchmark runner (TPR, FPR, Latency, CSV & PNG charts)
│   ├── evaluation_results.csv
│   ├── detection_rate_by_category.png
│   ├── guard_vs_baseline_comparison.png
│   └── latency_overhead.png
├── tests/
│   ├── __init__.py
│   ├── test_canonicalize.py
│   ├── test_normalize.py
│   ├── test_detectors_encoding.py
│   ├── test_detectors_invisible.py
│   ├── test_detectors_script_mix.py
│   ├── test_detectors_confusables.py
│   ├── test_policy.py
│   └── test_demo_app.py
└── README.md
```

---

## 4. Setup & Running

### Requirements
* Python 3.11+
* Dependencies: `fastapi`, `uvicorn`, `pytest`, `pandas`, `matplotlib`, `regex`, `confusable_homoglyphs`, `httpx`

### 1. Run Unit & Integration Tests
All 56 unit and end-to-end tests can be executed via `pytest`:
```bash
python -m pytest tests/ -v
```

### 2. Run the Evaluation Benchmark
Executes performance and detection rate evaluations against labeled corpora:
```bash
python eval/run_eval.py
```

### 3. Run the Demo Web Service
Start the FastAPI demo application (using port 8001 to avoid collisions with port 8000 services like Splunk):
```bash
uvicorn demo_app.main:app --host 127.0.0.1 --port 8001 --reload
```

#### Toggle Middleware (Demonstrating Attacks)
* **Guard Enabled (Default):**
  ```bash
  # In PowerShell:
  $env:GUARD_ENABLED="1"
  uvicorn demo_app.main:app --host 127.0.0.1 --port 8001 --reload
  ```
  Attempting to register a spoofed admin account returns **HTTP 400 Bad Request**:
  ```bash
  curl -X POST "http://127.0.0.1:8001/register" `
    -H "Content-Type: application/json" `
    -d "{\"username\": \"\u0430dmin\", \"email\": \"attacker@evil.com\"}"
  ```
  *Response:*
  ```json
  {
    "error": "Input rejected by Canonicalizer security policy",
    "field": "username",
    "field_type": "username",
    "reason": "[CRITICAL] Visual homoglyph impersonation: token 'аdmin' has skeleton 'admin', colliding with protected keyword 'admin'",
    "findings": [...]
  }
  ```

* **Guard Disabled (Vulnerability Demonstration):**
  ```bash
  $env:GUARD_ENABLED="0"
  uvicorn demo_app.main:app --host 127.0.0.1 --port 8001 --reload
  ```
  The same request succeeds with **HTTP 201 Created**, demonstrating how unprotected web services allow homoglyph account spoofing.

---

## 5. Evaluation Results

The evaluation benchmark tested 180 attacks across 6 categories and 180 benign inputs across 9 languages and styles against both **Canonicalizer** and a standard **Naive Baseline Validator** (ASCII keyword search).

### Security Detection Efficacy (True Positive Rate)

| Attack Category | Samples | Canonicalizer Detection | Naive Baseline Detection |
| :--- | :---: | :---: | :---: |
| **Nested Encoding** | 30 | **30 / 30 (100.0%)** | 7 / 30 (23.3%) |
| **Overlong UTF-8** | 30 | **30 / 30 (100.0%)** | 6 / 30 (20.0%) |
| **NFKC Mutation Collisions** | 30 | **30 / 30 (100.0%)** | 2 / 30 (6.7%) |
| **Confusable Homoglyphs** | 30 | **30 / 30 (100.0%)** | 0 / 30 (0.0%) |
| **Mixed-Script Evasion** | 30 | **30 / 30 (100.0%)** | 2 / 30 (6.7%) |
| **Invisible & Bidi Controls** | 30 | **30 / 30 (100.0%)** | 2 / 30 (6.7%) |
| **Overall Security TPR** | **180** | **100.0%** | **10.56%** |

### Multilingual False Positive Evaluation

| Benign Language / Category | Samples | False Positives | FPR (%) |
| :--- | :---: | :---: | :---: |
| **Standard English ASCII** | 20 | 0 | **0.0%** |
| **Hindi (Devanagari)** | 20 | 0 | **0.0%** |
| **Tamil** | 20 | 0 | **0.0%** |
| **Kannada** | 20 | 0 | **0.0%** |
| **Arabic** | 20 | 0 | **0.0%** |
| **Chinese (Simplified/Traditional)** | 20 | 0 | **0.0%** |
| **Accented European (French, German, etc.)** | 20 | 0 | **0.0%** |
| **Natural Emoji Text** | 20 | 0 | **0.0%** |
| **Legitimate URLs & Query Parameters** | 20 | 0 | **0.0%** |
| **Overall System FPR** | **180** | **0** | **0.0%** |

### Latency Overhead Benchmark

* **Average Guard Latency:** 0.0634 ms (~63 microseconds)
* **Median Guard Latency:** 0.0600 ms (~60 microseconds)
* **95th Percentile Latency:** 0.1029 ms (~102 microseconds)
* **Overhead:** < 0.07 ms added per incoming request, making it suitable for high-throughput microservice production environments.

### Visual Benchmark Artifacts
The evaluation automatically outputs three analytical charts saved in `eval/`:
1. `eval/detection_rate_by_category.png`: Bar comparison across all 6 attack categories.
2. `eval/guard_vs_baseline_comparison.png`: Detection (TPR) vs False Alarm (FPR) trade-off.
3. `eval/latency_overhead.png`: Box plot showing request latency overhead.

---

## 6. Viva Defense Quick Reference

1. **Why is Machine Learning intentionally avoided in this project?**
   * *Answer:* ML models (e.g., embeddings or classifiers) introduce non-deterministic decision boundaries, hallucinations, high inference latency (~10–50 ms), and are vulnerable to adversarial evasion perturbations. Security input validation requires strict, deterministic, sub-millisecond guarantees that can be formally explained and audited.

2. **Why does NFKC normalization need mutation tracking?**
   * *Answer:* If a system applies NFKC blindly, an attacker submitting fullwidth `＜script＞` will have their input transformed *into* dangerous ASCII `<script>` downstream. Canonicalizer tracks mutations at the character level and flags when non-ASCII compatibility characters fold into dangerous syntax characters.

3. **What is the difference between mixed-script and whole-script confusables?**
   * *Answer:* Mixed-script mixes characters from different scripts in a single token (`pаypal` with Cyrillic `а`), detected by `script_mix.py`. Whole-script confusables use lookalike characters entirely from one script (`rооt` where all letters are Cyrillic), evading mixed-script checks but caught by `confusables.py` via UTS #39 skeleton mapping.

4. **How are legitimate Indic or Arabic texts protected from false positives?**
   * *Answer:* The policy engine contextualizes by field type (`free_text` vs `username`). In free text, Indic scripts legitimately use `U+200C` (ZWNJ) and `U+200D` (ZWJ) for conjunct consonants. The engine verifies adjacent character scripts to allow legitimate orthographic ligatures while blocking deceptive hidden spaces.
