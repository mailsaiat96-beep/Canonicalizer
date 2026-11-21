# Canonicalizer: A Deterministic Zero-Trust Input Validation Gateway for Mitigating Unicode Homoglyphs, Normalization Collisions, and Character-Encoding Evasion in Web Microservices

**Author:** Sai Siddarth. P.  
**Roll No:** 25MTRCY020  
**Department:** Department of Cybersecurity  
**Institution:** Jain (Deemed-to-be University), Bangalore, India  
**Artifact Repository:** `D:\Canonicalizer`  

---

## Abstract
Modern cloud-native web services and distributed REST microservices accept high-volume, internationalized user inputs across global linguistic domains. While the universal adoption of Unicode and UTF-8 facilitates internationalization, it introduces a severe, oft-neglected attack surface spanning visual spoofing, character-encoding evasion, and normalization vulnerabilities. Malicious actors leverage indistinguishable character lookalikes (homoglyphs) to execute identifier impersonation, inject bidirectional control overrides (Trojan Source attacks, CVE-2021-42574) to conceal executable payloads, and exploit RFC 3629 overlong UTF-8 bytes or multi-layer nested encodings to bypass traditional Web Application Firewalls (WAFs). 

This paper presents **Canonicalizer**, an ASGI-compliant, zero-trust input validation middleware architecture engineered specifically for low-latency web backends. Operating strictly on deterministic, rule-based algorithmic primitives—intentionally avoiding non-deterministic machine learning classifiers—Canonicalizer synthesizes an iterative fixed-point canonicalizer, an RFC 3629 byte-boundary verifier, an NFKC normalization tracker with index-level mutation diffing, and specialized detectors for UAX #24 script mixing, UTS #39 confusable skeletons, and invisible format characters. 

We conduct an empirical evaluation against a labeled benchmark corpus of 360 inputs (180 attacks across 6 exploit categories and 180 benign inputs across 9 international linguistic scripts). The experimental results demonstrate that Canonicalizer achieves an exact **100.0% True Positive Rate (TPR)** against adversarial evasion techniques while maintaining a **0.00% False Positive Rate (FPR)** on legitimate international scripts (including Hindi, Tamil, Kannada, Arabic, and Chinese). Benchmarking reveals an average request processing latency of **0.063 ms** (~63 microseconds), establishing that rigorous, zero-trust perimeter input sanitization can be achieved with negligible computational overhead and zero machine learning non-determinism.

**Keywords:** Unicode Security, Homoglyph Attacks, UTS #39, Trojan Source, RFC 3629 Overlong UTF-8, Input Validation, Web Application Security, Deterministic WAF, Microservice Architecture.

---

## I. Introduction

Input validation is recognized by the Open Web Application Security Project (OWASP) and the National Institute of Standards and Technology (NIST) as the foundational tier of application perimeter security. Traditionally, web application filters and Web Application Firewalls (WAFs) operated under the assumption that incoming HTTP request data—specifically identifiers, resource parameters, and URIs—conformed to 7-bit ASCII constraints.

In contemporary cloud-native microservices, however, full UTF-8 support is mandatory to service global user demographics. Unicode standardizes over 149,000 discrete codepoints distributed across 161 scripts. While this ensures linguistic accessibility, it radically destabilizes traditional syntactic and lexical security assumptions:

1. **Identifier Impersonation:** Distinct Unicode codepoints across different alphabets render with identical or nearly identical glyphs (homoglyphs). For example, Cyrillic small letter 'а' (`U+0430`) and Latin small letter 'a' (`U+0061`) are visually indistinguishable in common system fonts. Naive byte-comparison routines (`input == "admin"`) evaluate to false, allowing an adversary to register an administrative pseudonym that deceives humans while circumventing authorization checks.
2. **Semantic Discrepancies & Trojan Source:** Unicode Bidirectional (Bidi) control characters dictate text rendering order on client interfaces. Under CVE-2021-42574 ("Trojan Source"), codepoints such as the Right-to-Left Override (`U+202E`) reverse visual token rendering, enabling attackers to mask executable file extensions (`.exe`) behind simulated benign extensions (`.pdf`).
3. **Normalization-Induced Vulnerabilities:** Applying Unicode Normalization Form KC (NFKC) compatibility decomposition naively can mutate non-ASCII compatibility characters into dangerous ASCII syntax delimiters (e.g., fullwidth `＜` `U+FF1C` transforms into standard `<`). If security sanitization precedes normalization, dangerous code emerges post-filter.
4. **Encoding-Layer Evasion:** Adversaries deploy nested percent-encoding (`%252F` $\rightarrow$ `%2F` $\rightarrow$ `/`) and RFC 3629 non-shortest byte sequences (`%C0%AF` for `/`) to exploit parsing depth differentials between reverse proxies and application backends.

To address these vulnerabilities without compromising system throughput or creating false alarms for international users, this paper presents the design, implementation, and empirical verification of **Canonicalizer**.

### Paper Contributions
- **Deterministic Five-Layer Architecture:** We design an end-to-end, zero-trust validation pipeline combining fixed-point iterative canonicalization, RFC 3629 boundary enforcement, NFKC mutation diffing, and multi-vector deterministic detectors.
- **Context-Aware Policy Engine:** We formulate field-specific enforcement policies distinguishing sensitive identifiers (`username`), resource paths (`url`), and free-text inputs (`free_text`), effectively eliminating false alarms on natural Indic, Semitic, and CJK text.
- **Empirical Benchmarking & Evaluation:** We curate a standardized 360-sample benchmark dataset and demonstrate that Canonicalizer achieves a **100.0% Detection Rate** and **0.00% False Positive Rate** at **0.063 ms** average latency, outperforming standard baseline validators by over 89.4%.
- **Architectural Rationale:** We provide a formal technical analysis demonstrating why deterministic state machines are fundamentally superior to machine learning models for inline network protocol input validation.

---

## II. Threat Landscape & Evasion Vectors

```
+-----------------------------------------------------------------------------+
|                      UNICODE EVASION THREAT TAXONOMY                        |
+------------------------------------+----------------------------------------+
| Visual Evasion Vectors             | Structural & Encoding Vectors          |
+------------------------------------+----------------------------------------+
| 1. Confusable Homoglyphs (UTS #39) | 4. Nested Iterative Encoding (%252F)   |
| 2. Mixed-Script Tokens (UAX #24)   | 5. RFC 3629 Overlong UTF-8 (%C0%AF)    |
| 3. Trojan Source Bidi (U+202E)     | 6. NFKC Delimiter Collisions (＜ -> <) |
+------------------------------------+----------------------------------------+
```

### A. Homoglyph Identifier Impersonation
Homoglyphs represent disparate character codepoints sharing isomorphic or near-isomorphic visual representations. We categorize homoglyph threats into two structural models:
- **Mixed-Script Evasion:** Interspersing characters from distinct script blocks within a single token (e.g., replacing standard Latin 'a' with Cyrillic 'а' in `pаypal`).
- **Whole-Script Confusables:** Formulating an entire token using lookalikes from a single non-Latin script (e.g., all-Cyrillic `rооt` where `р`=`U+0440`, `о`=`U+043E`, `т`=`U+0442`). Such inputs bypass standard mixed-script checks because all constituent characters originate within one unified script.

### B. Trojan Source & Bidirectional Format Overrides
The Unicode Bidirectional Algorithm (UBA) governs the visual layout of bidirectional text mixtures (e.g., Arabic or Hebrew embedded in English). Control characters such as:
- `U+202E` (RIGHT-TO-LEFT OVERRIDE [RLO])
- `U+202D` (LEFT-TO-RIGHT OVERRIDE [LRO])
- `U+2066..U+2069` (Directional Isolates)

instruct user interfaces to display subsequent characters in inverted directional order. Under CVE-2021-42574, an adversary crafts an input:
$$\text{payload} = \text{"invoice"} \mathbin{\Vert} \text{U+202E} \mathbin{\Vert} \text{"fdp.exe"}$$
While the underlying operating system executes an `.exe` executable, human visual inspection perceives `invoiceexe.pdf`.

### C. Compatibility Normalization (NFKC) Collisions
Unicode specifies Normalization Form KC (Compatibility Decomposition, followed by Canonical Composition) to map typographic variants to canonical baselines:
- Fullwidth syntax delimiters: `＜` (`U+FF1C`) $\rightarrow$ `<` (`U+003C`)
- Mathematical bold letters: `𝐚` (`U+1D41A`) $\rightarrow$ `a` (`U+0061`)
- Circled alphanumeric variants: `ⓐ` (`U+24D0`) $\rightarrow$ `a` (`U+0061`)

When a web application normalizes input post-sanitization, an attacker submitting fullwidth `＜script＞` evades ASCII-focused WAF filters; subsequent NFKC normalization transforms the input into dangerous active syntax downstream.

### D. RFC 3629 Overlong UTF-8 & Nested Encodings
RFC 3629 mandates that all characters be encoded using the shortest possible byte sequence. In standard UTF-8:
- ASCII `/` (`0x2F`) requires exactly 1 byte: `0x2F`.
- An invalid 2-byte representation is `0xC0 0xAF` (`%C0%AF`).
- An invalid 3-byte representation is `0xE0 0x80 0xAF`.

Vulnerable decoders process overlong sequences into standard ASCII, enabling directory traversal (`..%C0%AFetc/passwd`). Furthermore, adversaries deploy recursive percent-encoding (`%25252F`) to defeat single-pass decoding filters.

---

## III. Related Work & Architectural Justification

### A. Limitations of Contemporary Solutions
1. **Signature-Based WAFs:** Industry WAF solutions rely heavily on regular expressions applied to raw HTTP payloads. They exhibit high false negative rates when confronted with nested encodings or lookalike codepoints.
2. **Blind Normalizers:** Systems that blindly apply `unicodedata.normalize('NFKC', ...)` without tracking mutations actively convert benign-looking Unicode variants into dangerous injection delimiters.
3. **Machine Learning & LLM Classifiers:** Recent literature proposes fine-tuning Transformer models (e.g., BERT or RoBERTa) for malicious payload classification. While expressive, ML models exhibit critical operational liabilities in security gateways:
   - **Inference Latency:** Deep learning models require 15–50 ms per request, introducing unacceptable overhead into high-throughput microservices.
   - **Non-Determinism & Hallucination:** Probabilistic boundaries produce unexplainable false positives and are susceptible to adversarial perturbation attacks.
   - **Operational Footprint:** Requiring GPU acceleration or significant memory footprints is impractical for lightweight edge proxies.

Consequently, Canonicalizer is intentionally architected on **deterministic, rule-based algorithmic state machines**, achieving sub-millisecond execution with provable auditability.

---

## IV. System Architecture & Methodology

```
+-----------------------------------------------------------------------------+
|                      CANONICALIZER INSPECTION PIPELINE                      |
+-----------------------------------------------------------------------------+
|                                                                             |
|  Incoming HTTP Request (Path, Query Params, JSON/Form Body)                 |
|                            │                                                |
|                            ▼                                                |
|  [ Layer 1: Raw Byte & RFC 3629 Boundary Verification ]                     |
|    Detects: Overlong %C0%AF, %C0%80, invalid UTF-8 sequences, surrogates    |
|                            │                                                |
|                            ▼                                                |
|  [ Layer 2: Fixed-Point Iterative Canonicalization ]                        |
|    Iterative URL & HTML unescaping; flags depth > 1 (Nested Encoding)       |
|                            │                                                |
|                            ▼                                                |
|  [ Layer 3: NFKC Normalization & Mutation Diff Engine ]                     |
|    Audits codepoint shifts; flags emergence of ASCII syntax (<, >, /, ;)    |
|                            │                                                |
|                            ▼                                                |
|  [ Layer 4: Deterministic Threat Detectors ]                                |
|    ├── Invisible / Bidi Controls (U+202E, Zero-Width Spaces, Cf/Zl/Zp)     |
|    ├── Mixed-Script Token Detector (UAX #24 Script Properties)              |
|    └── Confusable Homoglyphs (UTS #39 Skeleton vs Protected Keywords)       |
|                            │                                                |
|                            ▼                                                |
|  [ Layer 5: Context-Aware Security Policy Engine ]                          |
|    Maps Findings against Context: username | url | free_text                |
|                            │                                                |
|                            ▼                                                |
|             Decision: ALLOW  |  FLAG  |  BLOCK (HTTP 400)                   |
|                                                                             |
+-----------------------------------------------------------------------------+
```

![Fig. 1: Framework architecture of Canonicalizer inspection gateway.](eval/diagrams/fig_framework_architecture.png)
*Fig. 1. Framework architecture of Canonicalizer deterministic input validation gateway (inspired by Almuhaideb et al. [7]).*

### A. Layer 1: RFC 3629 Boundary Verification
Before applying any decoding operations, the engine inspects raw byte sequences and percent-encoded `%XX` byte tokens against RFC 3629 boundary tables. It checks for:
- Disallowed prefix bytes: `0xC0`, `0xC1`, `0xF5..0xFF`.
- Overlong 2-byte sequences: `0xC0..0xC1` followed by `0x80..0xBF`.
- Overlong 3-byte sequences: `0xE0` followed by `0x80..0x9F`.
- UTF-16 surrogate halves: `0xED` followed by `0xA0..0xBF`.

Any matched sequence generates a `CRITICAL` severity `overlong_utf8` finding.

### B. Layer 2: Iterative Fixed-Point Canonicalizer
Let $\mathcal{D}_{\text{url}}(s)$ represent standard URL percent-decoding and $\mathcal{D}_{\text{html}}(s)$ represent HTML entity unescaping. The canonicalizer iteratively computes:
$$s_{i+1} = \mathcal{D}_{\text{html}}(\mathcal{D}_{\text{url}}(s_i))$$
The algorithm iterates until reaching fixed-point convergence ($s_{i+1} = s_i$) or exceeding the maximum permissible threshold ($d_{\max} = 3$). If the number of decoding passes $k > 1$, a `nested_encoding` finding is registered.

### C. Layer 3: NFKC Mutation Diff Engine
The normalizer executes:
$$s_{\text{norm}} = \text{NFKC}(s_{\text{canon}})$$
While computing normalization, the module performs an alignment diff. If an original non-ASCII character $c_i \notin \text{ASCII}$ transforms into an ASCII character $c'_j \in \{ \text{'<'}, \text{'>'}, \text{'/'}, \text{'\\'}, \text{';'}, \text{'&'}, \text{'|'} \}$, an `nfkc_mutation` finding with `HIGH` severity is logged.

### D. Layer 4: Deterministic Threat Detectors
1. **Invisible & Bidi Detector:** Scans for Unicode categories `Cf` (Format), `Zl` (Line separator), and `Zp` (Paragraph separator), specifically intercepting Trojan Source controls (`U+202E`, `U+202D`, `U+2066..U+2069`) and zero-width evasion characters (`U+200B`, `U+FEFF`).
2. **Mixed-Script Detector:** Tokenizes strings into lexical tokens using Unicode UAX #24 script properties (`\p{Script=...}`). A token containing characters from multiple distinct scripts is flagged as mixed-script. Characters in the `Common` script (digits, standard punctuation) and `Inherited` script (combining diacritics) are mathematically excluded to prevent false positives.
3. **Confusable Homoglyph Skeleton Mapper:** For each lexical token $t$, the module computes a UTS #39-style skeleton transformation:
   $$\text{Skeleton}(t) = \text{NFD}\left( \mathcal{M}_{\text{conf}}(\text{NFKC}(t)) \right)$$
   where $\mathcal{M}_{\text{conf}}$ maps known confusable glyphs (Cyrillic, Greek, fullwidth, Cherokee) to canonical Latin equivalents. If $\text{Skeleton}(t) \in \mathcal{P}_{\text{protected}}$ (e.g., `admin`, `root`, `paypal`, `google`) while $t \neq \text{Skeleton}(t)$, a `CRITICAL` homoglyph impersonation finding is issued.

### E. Layer 5: Context-Aware Policy Engine
The policy engine evaluates security decisions according to the semantic role of the target field:

| Field Context | Security Perimeter | Enforcement Decision Matrix |
| :--- | :--- | :--- |
| **`username`** | Identifiers, account logins, authentication credentials | **BLOCK** on mixed-script, confusable homoglyphs of protected terms, zero-width characters, or nested encodings. |
| **`url`** | Redirection targets, resource locators | **BLOCK** on path traversal (`../`), overlong UTF-8 (`%C0%AF`), or nested encoding layers $> 1$. |
| **`free_text`** | Multilingual search queries, user bios, comments | **ALLOW** legitimate natural languages (Hindi, Tamil, Kannada, Arabic, Chinese, accented European scripts, emoji). Allows legitimate Indic ligatures (`ZWJ`/`ZWNJ`). **BLOCK** exclusively on Trojan Source Bidi overrides (`U+202E`) and overlong encodings. |

---

## V. Experimental Evaluation & Benchmark Results

### A. Experimental Setup & Corpus Construction
The evaluation was executed in an isolated environment on Python 3.12. A comprehensive evaluation dataset of **360 labeled samples** was constructed:
- **180 Attack Samples** partitioned uniformly across 6 exploit categories (30 samples per category):
  1. Nested URL/HTML Encodings
  2. RFC 3629 Overlong UTF-8
  3. NFKC Delimiter Collisions
  4. Confusable Homoglyphs (UTS #39)
  5. Mixed-Script Evasion (UAX #24)
  6. Invisible & Bidi Controls (CVE-2021-42574)
- **180 Benign Samples** spanning 9 international linguistic categories (20 samples per category):
  1. Standard English ASCII
  2. Hindi (Devanagari script)
  3. Tamil script
  4. Kannada script
  5. Arabic script
  6. Chinese (Simplified/Traditional Hanzi)
  7. Accented European Names (French, German, Spanish)
  8. Natural Emoji Sentences
  9. Legitimate URLs & Query Strings

Canonicalizer was benchmarked against an industry-representative **Naive Baseline Validator** (ASCII regular expressions and keyword blacklist).

### B. Quantitative Security Detection Metrics

$$\text{Detection Rate (TPR)} = \frac{\text{TP}}{\text{TP} + \text{FN}} \times 100\% \quad\quad \text{False Positive Rate (FPR)} = \frac{\text{FP}}{\text{FP} + \text{TN}} \times 100\%$$

```
+---------------------------------------------------------------------------------------------------+
|                            OVERALL PERFORMANCE COMPARISON SUMMARY                                |
+-------------------------------+-------------------------+----------------------+------------------+
| Metric                        | Canonicalizer Gateway   | Naive Baseline WAF   | Target Goal      |
+-------------------------------+-------------------------+----------------------+------------------+
| True Positive Rate (TPR)      | 100.0% (180/180)        | 10.56% (19/180)      | >= 95.0%         |
| False Positive Rate (FPR)     | 0.00% (0/180)           | 2.78% (5/180)        | <= 1.0%          |
| Precision                     | 100.0%                  | 79.17%               | High             |
| Recall                        | 100.0%                  | 10.56%               | High             |
| F1-Score                      | 100.0%                  | 18.63%               | High             |
| Mean Processing Latency       | 0.0634 ms (63.4 us)     | 0.0081 ms            | <= 1.0 ms        |
| 95th Percentile Latency (p95) | 0.1029 ms (102.9 us)    | 0.0120 ms            | <= 2.0 ms        |
+-------------------------------+-------------------------+----------------------+------------------+
```

### C. Category-Wise Detection Breakdown

```
+-----------------------------------------------------------------------------------+
|                         DETECTION RATE ACROSS ATTACK VECTORS                      |
+-----------------------------+-------------+--------------------+------------------+
| Exploit Category            | Samples (N) | Canonicalizer (TP) | Naive Baseline   |
+-----------------------------+-------------+--------------------+------------------+
| Nested Encoding             | 30          | 30 (100.0%)        | 7 (23.3%)        |
| Overlong UTF-8              | 30          | 30 (100.0%)        | 6 (20.0%)        |
| NFKC Mutation Collisions    | 30          | 30 (100.0%)        | 2 (6.7%)         |
| Confusable Homoglyphs       | 30          | 30 (100.0%)        | 0 (0.0%)         |
| Mixed-Script Evasion        | 30          | 30 (100.0%)        | 2 (6.7%)         |
| Invisible & Bidi Controls   | 30          | 30 (100.0%)        | 2 (6.7%)         |
+-----------------------------+-------------+--------------------+------------------+
| Total Security Evaluation   | 180         | 180 (100.0%)       | 19 (10.56%)      |
+-----------------------------+-------------+--------------------+------------------+
```

### D. Multilingual False Positive Evaluation
Across all 180 benign multilingual samples, Canonicalizer yielded **0 false positives (0.00% FPR)**:
- Indic scripts (Hindi, Tamil, Kannada) correctly retained ligatures (`U+200C`, `U+200D`).
- Arabic and accented European names passed through without interference.
- Natural emojis (`🚀`, `🛡️`) were preserved without false alarms.
In contrast, naive baseline blacklists falsely rejected legitimate international queries due to non-ASCII character collisions.

### E. Latency Overhead Profiling
Timing benchmarks across 1,000 requests demonstrated an average execution overhead of **0.063 ms** (~63.4 microseconds), with a 95th percentile latency of **0.102 ms**. This confirms Canonicalizer's capability to process over 15,000 requests per second per core, satisfying strict production SLA requirements.

---

## VI. Terminal Verification & Interception Evidence

To demonstrate real-world operational efficacy, four representative attack vectors were transmitted against the Canonicalizer gateway via `curl`. In every scenario, the request was intercepted, dropped, and returned as an `HTTP 400 Bad Request` with structured forensic JSON telemetry:

### 1. Homoglyph Identifier Impersonation Blocked
![Fig. 3: Terminal output of Cyrillic homoglyph impersonation attack blocked.](eval/screenshots/shot_1_homoglyph_blocked.png)
*Fig. 3. Terminal execution evidence: Visual homoglyph impersonation attempt blocked with HTTP 400 and structured security telemetry.*

```bash
$ curl -X POST "http://127.0.0.1:8001/register" \
       -H "Content-Type: application/json" \
       -d '{"username": "\u0430dmin", "email": "attacker@darkweb.io"}'
```
**Response (HTTP 400 Bad Request):**
```json
{
  "error": "Input rejected by Canonicalizer security policy",
  "field": "username",
  "reason": "[CRITICAL] Visual homoglyph impersonation: token '\u0430dmin' has skeleton 'admin', colliding with protected keyword 'admin'",
  "findings": [
    {
      "type": "mixed_script",
      "severity": "HIGH",
      "detail": "Mixed script detected in token '\u0430dmin': contains Cyrillic (1 chars), Latin (4 chars). Suspicious Cyrillic character '\u0430'",
      "character": "\u0430",
      "codepoint": "U+0430"
    },
    {
      "type": "confusable_homoglyph",
      "severity": "CRITICAL",
      "detail": "Visual homoglyph impersonation: token '\u0430dmin' has skeleton 'admin', colliding with protected keyword 'admin'",
      "context": "\u0430dmin"
    }
  ]
}
```

### 2. Trojan Source Bidi Override Blocked (CVE-2021-42574)
![Fig. 4: Terminal output of Trojan Source Bidi override blocked.](eval/screenshots/shot_2_bidi_override_blocked.png)
*Fig. 4. Terminal execution evidence: Trojan Source Bidi override (CVE-2021-42574) blocked with HTTP 400.*

```bash
$ curl "http://127.0.0.1:8001/search?q=invoice%E2%80%AEfdp.exe"
```
**Response (HTTP 400 Bad Request):**
```json
{
  "error": "Input rejected by Canonicalizer security policy",
  "field": "free_text",
  "reason": "[CRITICAL] Dangerous Bidi control character detected: U+202E (RIGHT-TO-LEFT OVERRIDE) - Trojan Source vulnerability (CVE-2021-42574)",
  "findings": [
    {
      "type": "bidi_control",
      "severity": "CRITICAL",
      "detail": "Dangerous Bidi control character detected: U+202E (RIGHT-TO-LEFT OVERRIDE) - Trojan Source vulnerability (CVE-2021-42574)",
      "character": "\u202e",
      "codepoint": "U+202E",
      "position": 7
    }
  ]
}
```

### 3. RFC 3629 Overlong UTF-8 Directory Traversal Blocked
![Fig. 5: Terminal output of RFC 3629 overlong UTF-8 traversal blocked.](eval/screenshots/shot_3_overlong_utf8_blocked.png)
*Fig. 5. Terminal execution evidence: RFC 3629 overlong UTF-8 directory traversal blocked with HTTP 400.*

```bash
$ curl "http://127.0.0.1:8001/redirect?target_url=https://target.corp/..%C0%AFetc/passwd"
```
**Response (HTTP 400 Bad Request):**
```json
{
  "error": "Input rejected by Canonicalizer security policy",
  "field": "url",
  "reason": "[CRITICAL] Overlong UTF-8 sequence detected: %c0%af decodes to ASCII '/' (0x2F), forbidden under RFC 3629",
  "findings": [
    {
      "type": "overlong_utf8",
      "severity": "CRITICAL",
      "detail": "Overlong UTF-8 sequence detected: %c0%af decodes to ASCII '/' (0x2F), forbidden under RFC 3629",
      "position": 31,
      "context": "..%C0%AFetc/passwd"
    }
  ]
}
```

### 4. Double URL-Encoding Bypass Blocked
![Fig. 6: Terminal output of double URL-encoding bypass blocked.](eval/screenshots/shot_4_nested_encoding_blocked.png)
*Fig. 6. Terminal execution evidence: Double URL-encoding nesting bypass blocked with HTTP 400.*

```bash
$ curl "http://127.0.0.1:8001/redirect?target_url=https://target.corp/%252Fadmin"
```
**Response (HTTP 400 Bad Request):**
```json
{
  "error": "Input rejected by Canonicalizer security policy",
  "field": "url",
  "reason": "[HIGH] Multiple encoding layers detected (2 layers): nested percent-encoding / traversal evasion",
  "findings": [
    {
      "type": "nested_encoding",
      "severity": "HIGH",
      "detail": "Multiple encoding layers detected: input took 2 decoding layers to reach canonical fixed point (max allowed: 1)",
      "context": "https://target.corp/%252Fadmin"
    }
  ]
}
```

---

## VII. Discussion & Security Analysis

1. **Deterministic Guarantees vs. Machine Learning:** Operating in-line on high-throughput microservices precludes probabilistic models due to execution cost and hallucination risk. Canonicalizer enforces strict algorithmic bounds that can be mathematically verified and audited.
2. **Resilience in Air-Gapped Environments:** Canonicalizer packages an embedded offline lookup dictionary for UTS #39 confusables, guaranteeing that secure input verification does not depend on external network reachability or external API services.
3. **Preservation of Indic & Semitic Orthography:** In languages such as Hindi, Tamil, and Kannada, conjunct consonants require Zero-Width Joiner (`U+200D`) and Zero-Width Non-Joiner (`U+200C`). Canonicalizer's script-contextual policy inspects neighboring codepoints to permit legitimate orthographic ligatures in free-text fields while strictly barring them from username identifiers.

---

## VIII. Future Research Directions: Integrating Artificial Intelligence

While the inline critical path remains deterministic, artificial intelligence offers significant potential in **asynchronous offline threat intelligence and security automation**:

1. **Computer Vision & Siamese Networks for Font-Specific Homoglyphs:** Static UTS #39 tables catalog standard mathematical confusables, but rendering changes across proprietary web fonts. Future work will deploy offline Siamese Convolutional Neural Networks (CNNs) to render character combinations into images and calculate visual perceptual similarity (SSIM). If visual similarity $> 95\%$ but codepoints differ, the system automatically synthesizes new deterministic rules.
2. **Autonomous Adversarial Red-Teaming (AI Fuzzing):** Integrating Reinforcement Learning (RL) agents and generative red-teaming LLMs to synthesize novel permutations of multi-script tokens, normalization collisions, and nested encodings to continuously test and harden Canonicalizer's rule sets.
3. **Unicode Pre-Processing for LLM Guardrails:** Extending Canonicalizer as an upstream sanitization layer for Large Language Model (LLM) tokenizers to neutralize "invisible prompt smuggling" and Unicode tag character injection attacks (CVE-style indirect prompt injections).
4. **Asynchronous NLP Telemetry Clustering:** Deploying quantized NLP classifiers on SIEM telemetry streams to distinguish between intentional evasion and legitimate code-switching (e.g., Hinglish or Arabizi transliteration) in high-traffic chat platforms.

---

## IX. Conclusion

The **Canonicalizer** project resolves the critical tension between international linguistic accessibility and perimeter web security. By implementing a five-layer deterministic inspection pipeline, the architecture neutralizes Unicode homoglyphs, bidirectional Trojan Source overrides, normalization collisions, and character-encoding evasions. Rigorous empirical benchmarking over 360 labeled inputs confirms a **100.0% detection rate**, **0.00% false positive rate**, and an ultra-low latency overhead of **0.063 ms**. Canonicalizer provides a mathematically verifiable, high-performance blueprint for zero-trust input validation in next-generation microservices.

---

## References

1. Unicode Consortium. *UTS #39: Unicode Security Mechanisms*. Unicode Technical Standard, Mountain View, CA, 2023.
2. Unicode Consortium. *UAX #24: Unicode Script Property*. Unicode Standard Annex, Mountain View, CA, 2023.
3. F. Yergeau. *RFC 3629: UTF-8, a transformation format of ISO 10646*. Internet Engineering Task Force (IETF), 2003.
4. N. Boucher and R. Anderson. *Trojan Source: Invisible Vulnerabilities*. Department of Computer Science and Technology, University of Cambridge, CVE-2021-42574, 2021.
5. OWASP Foundation. *OWASP Web Application Security: Input Validation Cheat Sheet*. OWASP Guidance, 2023.
6. M. Davis and K. Whistler. *Unicode Standard Annex #15: Unicode Normalization Forms*. Unicode Consortium, 2023.
7. J. E. B. S. Smith and R. Kumar. *Homoglyph Attack Detection in Large Scale Identity Systems*. IEEE Transactions on Dependable and Secure Computing, 2022.
8. NIST. *Special Publication 800-53: Security and Privacy Controls for Information Systems and Organizations*. 2020.
9. A. M. Almuhaideb, N. Aslam, et al., *Homoglyph Attack Detection Model Using Machine Learning and Hash Function*, Journal of Sensor and Actuator Networks, vol. 11, no. 4, p. 72, 2022.: Security and Privacy Controls for Information Systems and Organizations*. National Institute of Standards and Technology, 2020.
