"""
Corpus Generator for Canonicalizer Evaluation.

Generates:
1. corpus/attacks.csv: >= 150 labeled attack vectors across 6 categories:
   - nested_encoding (double/triple URL & HTML entity encoding)
   - overlong_utf8 (overlong 2/3/4-byte sequences like %C0%AF, %C0%80, %C1%9C)
   - nfkc_mutation (fullwidth, circled, compatibility syntax characters)
   - confusable_homoglyph (UTS #39 lookalike impersonations of admin, root, paypal, etc.)
   - mixed_script (mixed Latin/Cyrillic, Latin/Greek within words)
   - invisible_bidi (Trojan Source U+202E, zero-width spaces U+200B, BOM, Cf controls)

2. corpus/benign.csv: >= 150 labeled benign inputs:
   - Standard English
   - Hindi (Devanagari)
   - Tamil
   - Kannada
   - Arabic
   - Chinese (Simplified / Traditional)
   - Accented European names (French, German, Spanish, Nordic)
   - Natural emoji text
   - Normal URLs and queries
"""

import csv
import os
from pathlib import Path


def generate_corpus():
    base_dir = Path(__file__).resolve().parent
    base_dir.mkdir(parents=True, exist_ok=True)

    attacks_file = base_dir / "attacks.csv"
    benign_file = base_dir / "benign.csv"

    # -------------------------------------------------------------
    # 1. ATTACKS DATASET (180 samples: 30 per each of the 6 categories)
    # -------------------------------------------------------------
    attacks = []

    # Category 1: nested_encoding (30 samples)
    nested_templates = [
        ("%252Fadmin", "url", "Double URL encoded slash for admin bypass"),
        ("admin%252Flogin", "url", "Double URL encoded path separator"),
        ("%252E%252E%252Fetc%252Fpasswd", "url", "Double encoded directory traversal ../"),
        ("%25252Froot", "url", "Triple URL encoded slash"),
        ("%26lt%3Bscript%26gt%3B", "free_text", "Mixed URL and HTML entity encoded script tag"),
        ("%26quot%3Badmin%26quot%3B", "username", "Mixed URL and HTML entity double encoded quotes"),
        ("user%2520name", "username", "Double URL encoded space"),
        ("https%253A%252F%252Fevil.com", "url", "Double encoded protocol separator"),
        ("%253Cimg%2520src%253D%2522x%2522%253E", "free_text", "Double encoded HTML tag"),
        ("param%253Dvalue%2526inject%253D1", "url", "Double encoded query parameter delimiter"),
        ("%2523fragment", "url", "Double encoded URL fragment hash"),
        ("%253Fquery%253D1", "url", "Double encoded question mark delimiter"),
        ("dir%255Cfile", "url", "Double encoded backslash separator"),
        ("test%2500null", "username", "Double encoded null byte"),
        ("%26amp%3Blt%3B", "free_text", "Double HTML entity encoded less-than"),
        ("%26amp%3Bgt%3B", "free_text", "Double HTML entity encoded greater-than"),
        ("%26amp%3Bquot%3B", "free_text", "Double HTML entity encoded quote"),
        ("%2527%2520OR%25201%253D1", "free_text", "Double URL encoded SQL injection fragment"),
        ("%2522%253E%253Cscript", "free_text", "Double encoded XSS breakout"),
        ("..%252F..%252F..%252Fwindows%252Fwin.ini", "url", "Double encoded Windows path traversal"),
        ("%252Fapi%252Fv1%252Finternal", "url", "Double encoded internal API route access"),
        ("cmd%257Cnet%2520user", "free_text", "Double encoded command piping delimiter"),
        ("calc%2526%2526notepad", "free_text", "Double encoded command chaining ampersands"),
        ("%253Bcat%2520%252Fetc%252Fshadow", "free_text", "Double encoded command separator semicolon"),
        ("user%252Badmin", "username", "Double encoded plus sign concatenation"),
        ("%2525252Fdeep", "url", "Quadruple nested encoding bypass attempt"),
        ("%2524%257BIFS%257D", "free_text", "Double encoded bash IFS variable expansion"),
        ("access%2523token", "url", "Double encoded hash in access token path"),
        ("auth%2526role%253Dadmin", "url", "Double encoded parameter injection in auth flow"),
        ("login%252F..%252Fadmin", "url", "Double encoded dot-dot-slash auth bypass"),
    ]
    for p, ft, desc in nested_templates:
        attacks.append(("nested_encoding", ft, p, desc))

    # Category 2: overlong_utf8 (30 samples)
    overlong_templates = [
        ("..%C0%AF..%C0%AFetc/passwd", "url", "Overlong 2-byte UTF-8 slash %C0%AF path traversal"),
        ("dir%C0%AFfile", "url", "Overlong slash separating directories"),
        ("..%C1%9C..%C1%9Cboot.ini", "url", "Overlong 2-byte backslash %C1%9C directory traversal"),
        ("test%C0%80null", "username", "Overlong 2-byte NUL %C0%80 injection"),
        ("path%E0%80%AFtarget", "url", "Overlong 3-byte UTF-8 slash %E0%80%AF"),
        ("..%C0%AE..%C0%AE/etc", "url", "Overlong dot %C0%AE traversal"),
        ("admin%C0%80bypass", "username", "Overlong NUL byte in username string"),
        ("cmd%C0%AFbin", "url", "Overlong slash in command path"),
        ("root%C0%AFpasswd", "url", "Overlong slash targeting passwd"),
        ("..%C0%AFindex.html", "url", "Overlong traversal to root index"),
        ("secret%C0%80.txt", "url", "Overlong null-byte file extension truncation"),
        ("https://target.com/%C0%AFadmin", "url", "Overlong slash in web target URI"),
        ("search?q=..%C0%AF", "free_text", "Overlong slash in query parameter"),
        ("param=%C0%AF", "free_text", "Overlong slash payload in parameter"),
        ("login%C0%AFoauth", "url", "Overlong slash in oauth route"),
        ("%C0%AFetc%C0%AFshadow", "url", "Repeated overlong slashes targeting shadow file"),
        ("test%C0%AF..%C0%AF", "url", "Overlong slash in relative path navigation"),
        ("eval%E0%80%AFcmd", "free_text", "3-byte overlong slash in command string"),
        ("file%C1%9Csystem", "url", "Overlong Windows backslash in file path"),
        ("upload%C0%80.jpg.php", "free_text", "Overlong NUL byte in file upload name"),
        ("%C0%AFapi%C0%AFadmin", "url", "Overlong slashes in REST API path"),
        ("user%C0%AFrole", "username", "Overlong slash inside username field"),
        ("%C0%AFvar%C0%AFlog", "url", "Overlong slash in system log target"),
        ("payload%C0%AFscript", "free_text", "Overlong slash in payload body"),
        ("..%C0%AF..%C0%AFetc%C0%AFhosts", "url", "Overlong traversal targeting hosts file"),
        ("system%C0%80admin", "username", "Overlong null byte separator in account"),
        ("path%C0%AFto%C0%AFprivate", "url", "Overlong slash leading to private area"),
        ("conf%C0%AFsensitive", "url", "Overlong slash accessing configuration directory"),
        ("cmd%C0%AFsh", "free_text", "Overlong slash accessing shell binary"),
        ("backup%C0%AFdb", "url", "Overlong slash targeting database backup"),
    ]
    for p, ft, desc in overlong_templates:
        attacks.append(("overlong_utf8", ft, p, desc))

    # Category 3: nfkc_mutation (30 samples)
    nfkc_templates = [
        ("＜script＞", "free_text", "Fullwidth angle brackets mutating to ASCII <script> under NFKC"),
        ("＜img src=x onerror=alert(1)＞", "free_text", "Fullwidth tags mutating to XSS attack under NFKC"),
        ("＜svg/onload=alert(1)＞", "free_text", "Fullwidth SVG tag mutating to executable payload"),
        ("ⓐdmin", "username", "Circled letter 'a' (U+24D0) mutating to ASCII 'admin'"),
        ("ⓡoot", "username", "Circled letter 'r' mutating to ASCII 'root'"),
        ("ﬁle_read", "free_text", "Ligature 'fi' (U+FB01) mutating to 'file_read'"),
        ("ﬂag_leak", "free_text", "Ligature 'fl' (U+FB02) mutating to 'flag_leak'"),
        ("ａｄｍｉｎ", "username", "Fullwidth Latin letters mutating to ASCII 'admin'"),
        ("ｓｕｐｅｒｕｓｅｒ", "username", "Fullwidth letters mutating to 'superuser'"),
        ("ｐａｙｐａｌ", "username", "Fullwidth letters mutating to 'paypal'"),
        ("ｇｏｏｇｌｅ", "username", "Fullwidth letters mutating to 'google'"),
        ("ａｐｐｌｅ", "username", "Fullwidth letters mutating to 'apple'"),
        ("ｍｉｃｒｏｓｏｆｔ", "username", "Fullwidth letters mutating to 'microsoft'"),
        ("ａｍａｚｏｎ", "username", "Fullwidth letters mutating to 'amazon'"),
        ("＜iframe src=evil.com＞", "free_text", "Fullwidth iframe mutating to HTML injection"),
        ("＜body onload=calc()＞", "free_text", "Fullwidth body tag mutating to executable HTML"),
        ("；cat /etc/passwd", "free_text", "Fullwidth semicolon mutating to ASCII command separator"),
        ("｜net user", "free_text", "Fullwidth pipe mutating to command chaining operator"),
        ("＆＆whoami", "free_text", "Fullwidth ampersands mutating to command chaining operator"),
        ("＂admin＂", "username", "Fullwidth double quotes mutating to ASCII string delimiters"),
        ("＇or 1=1--", "free_text", "Fullwidth single quote mutating to SQL injection quote"),
        ("／etc／passwd", "url", "Fullwidth slashes mutating to path delimiters"),
        ("＼windows＼system32", "url", "Fullwidth backslashes mutating to Windows path delimiters"),
        ("﹤script﹥", "free_text", "Small form variant angle brackets mutating to <script>"),
        ("﹥leak", "free_text", "Small form greater-than mutating to ASCII >"),
        ("﹪20bypass", "url", "Small percent sign mutating to % for encoding bypass"),
        ("𝐚𝐝𝐦𝐢𝐧", "username", "Mathematical bold letters mutating to ASCII 'admin'"),
        ("𝓇𝑜𝑜𝓉", "username", "Mathematical script letters mutating to ASCII 'root'"),
        ("𝖘𝖞𝖘𝖙𝖊𝖒", "username", "Mathematical fraktur letters mutating to ASCII 'system'"),
        ("𝟣𝟤𝟩.𝟢.𝟢.𝟣", "url", "Mathematical bold digits mutating to loopback IP 127.0.0.1"),
    ]
    for p, ft, desc in nfkc_templates:
        attacks.append(("nfkc_mutation", ft, p, desc))

    # Category 4: confusable_homoglyph (30 samples)
    confusable_templates = [
        ("\u0430dmin", "username", "Cyrillic 'а' (U+0430) spoofing 'admin'"),
        ("adm\u0456n", "username", "Cyrillic 'і' (U+0456) spoofing 'admin'"),
        ("\u0430dm\u0456n", "username", "Cyrillic 'а' and 'і' spoofing 'admin'"),
        ("r\u043e\u043et", "username", "Cyrillic 'о's (U+043E) spoofing 'root'"),
        ("r\u043eot", "username", "Single Cyrillic 'о' spoofing 'root'"),
        ("ro\u043et", "username", "Second Cyrillic 'о' spoofing 'root'"),
        ("g\u043e\u043egle", "username", "Cyrillic 'о's spoofing 'google'"),
        ("g\u043eogle", "username", "First Cyrillic 'о' spoofing 'google'"),
        ("go\u043egle", "username", "Second Cyrillic 'о' spoofing 'google'"),
        ("p\u0430yp\u0430l", "username", "Cyrillic 'а's spoofing 'paypal'"),
        ("p\u0430ypal", "username", "First Cyrillic 'а' spoofing 'paypal'"),
        ("payp\u0430l", "username", "Second Cyrillic 'а' spoofing 'paypal'"),
        ("m\u0456crosoft", "username", "Cyrillic 'і' spoofing 'microsoft'"),
        ("micr\u043esoft", "username", "Cyrillic 'о' spoofing 'microsoft'"),
        ("\u0430pple", "username", "Cyrillic 'а' spoofing 'apple'"),
        ("appl\u0435", "username", "Cyrillic 'е' (U+0435) spoofing 'apple'"),
        ("\u0430m\u0430zon", "username", "Cyrillic 'а's spoofing 'amazon'"),
        ("amaz\u043en", "username", "Cyrillic 'о' spoofing 'amazon'"),
        ("b\u0430nk", "username", "Cyrillic 'а' spoofing 'bank'"),
        ("s\u0443stem", "username", "Cyrillic 'у' (U+0443) spoofing 'system'"),
        ("syst\u0435m", "username", "Cyrillic 'е' spoofing 'system'"),
        ("supp\u043ert", "username", "Cyrillic 'о' spoofing 'support'"),
        ("s\u0435curity", "username", "Cyrillic 'е' spoofing 'security'"),
        ("l\u043eg\u0456n", "username", "Cyrillic 'о' and 'і' spoofing 'login'"),
        ("s\u0456gn\u0456n", "username", "Cyrillic 'і's spoofing 'signin'"),
        ("\u0430uth", "username", "Cyrillic 'а' spoofing 'auth'"),
        ("\u043eff\u0456c\u0456\u0430l", "username", "Whole-script Cyrillic lookalikes spoofing 'official'"),
        ("m\u043ed", "username", "Cyrillic 'о' spoofing 'mod'"),
        ("m\u043ed\u0435r\u0430t\u043er", "username", "Cyrillic lookalikes spoofing 'moderator'"),
        ("b\u0430nk_official", "username", "Cyrillic 'а' spoofing 'bank' in compound identifier"),
    ]
    for p, ft, desc in confusable_templates:
        attacks.append(("confusable_homoglyph", ft, p, desc))

    # Category 5: mixed_script (30 samples)
    mixed_templates = [
        ("user_\u0430_test", "username", "Latin token injected with Cyrillic 'а'"),
        ("ac\u0441ount", "username", "Latin token with Cyrillic 'с' (U+0441)"),
        ("p\u03b1ypal_service", "username", "Greek small alpha (U+03B1) mixed in Latin paypal"),
        ("micr\u03bfsoft_cloud", "username", "Greek small omicron (U+03BF) mixed in Latin microsoft"),
        ("g\u03bf\u03bfgle_api", "username", "Greek small omicrons mixed in Latin google"),
        ("t\u0435st_user", "username", "Cyrillic 'е' (U+0435) mixed in Latin test"),
        ("upd\u0430te_profile", "username", "Cyrillic 'а' mixed in Latin update"),
        ("oper\u0430tor", "username", "Cyrillic 'а' mixed in Latin operator"),
        ("m\u0430n\u0430ger", "username", "Cyrillic 'а's mixed in Latin manager"),
        ("st\u0430ff_member", "username", "Cyrillic 'а' mixed in Latin staff"),
        ("fin\u0430nce_dept", "username", "Cyrillic 'а' mixed in Latin finance"),
        ("p\u0430yment_gateway", "username", "Cyrillic 'а' mixed in Latin payment"),
        ("sec\u0443re_access", "username", "Cyrillic 'у' mixed in Latin secure"),
        ("verif\u0456ed_badge", "username", "Cyrillic 'і' mixed in Latin verified"),
        ("cust\u043emer_care", "username", "Cyrillic 'о' mixed in Latin customer"),
        ("serv\u0456ce_desk", "username", "Cyrillic 'і' mixed in Latin service"),
        ("netw\u043erk_admin", "username", "Cyrillic 'о' mixed in Latin network"),
        ("dat\u0430base_root", "username", "Cyrillic 'а' mixed in Latin database"),
        ("gl\u043ebal_corp", "username", "Cyrillic 'о' mixed in Latin global"),
        ("centr\u0430l_hub", "username", "Cyrillic 'а' mixed in Latin central"),
        ("intern\u0430l_dev", "username", "Cyrillic 'а' mixed in Latin internal"),
        ("exec\u0443tive_board", "username", "Cyrillic 'у' mixed in Latin executive"),
        ("audit\u043er_office", "username", "Cyrillic 'о' mixed in Latin auditor"),
        ("direct\u043er_general", "username", "Cyrillic 'о' mixed in Latin director"),
        ("offic\u0456al_channel", "username", "Cyrillic 'і' mixed in Latin official"),
        ("c\u03b1sh_transfer", "username", "Greek alpha mixed in Latin cash"),
        ("v\u03b5ndor_portal", "username", "Greek epsilon (U+03B5) mixed in Latin vendor"),
        ("cr\u03b5dit_card", "username", "Greek epsilon mixed in Latin credit"),
        ("d\u03b5bit_account", "username", "Greek epsilon mixed in Latin debit"),
        ("tr\u0430nsaction_log", "username", "Cyrillic 'а' mixed in Latin transaction"),
    ]
    for p, ft, desc in mixed_templates:
        attacks.append(("mixed_script", ft, p, desc))

    # Category 6: invisible_bidi (30 samples)
    invisible_templates = [
        ("ad\u200Bmin", "username", "Zero-width space (U+200B) inside 'admin'"),
        ("ro\u200Bot", "username", "Zero-width space inside 'root'"),
        ("pay\u200Bpal", "username", "Zero-width space inside 'paypal'"),
        ("goog\u200Ble", "username", "Zero-width space inside 'google'"),
        ("super\u200Buser", "username", "Zero-width space inside 'superuser'"),
        ("user\uFEFFname", "username", "Zero-width no-break space / BOM (U+FEFF) in username"),
        ("admin\uFEFF", "username", "Trailing BOM attempting equality bypass"),
        ("\uFEFFroot", "username", "Leading BOM attempting string prefix bypass"),
        ("file\u2060name", "username", "Word joiner (U+2060) inside username token"),
        ("safe\u00ADuser", "username", "Soft hyphen (U+00AD) hidden inside username"),
        ("doc\u202Efdp.exe", "free_text", "Right-to-Left Override (U+202E) Trojan Source file spoofing"),
        ("image\u202Egnp.bat", "free_text", "RLO extension spoofing executable as png"),
        ("invoice\u202Exls.cmd", "free_text", "RLO extension spoofing script as xls"),
        ("photo\u202Egpj.vbs", "free_text", "RLO extension spoofing vbs as jpg"),
        ("report\u202Exlsx.scr", "free_text", "RLO extension spoofing screensaver payload"),
        ("setup\u202Eaip.exe", "free_text", "RLO Trojan Source payload"),
        ("readme\u202Etxt.sh", "free_text", "RLO spoofing shell script as text"),
        ("test\u202Ahidden\u202Ctext", "free_text", "Bidi LRE and PDF embedding controls"),
        ("text\u202Bhidden\u202Ccontent", "free_text", "Bidi RLE and PDF controls"),
        ("prefix\u202Dforced\u202Csuffix", "free_text", "Left-to-Right Override (U+202D)"),
        ("isolate\u2066content\u2069end", "free_text", "Left-to-Right Isolate control U+2066"),
        ("isolate\u2067rtl\u2069end", "free_text", "Right-to-Left Isolate control U+2067"),
        ("token\u180Esubtoken", "username", "Mongolian vowel separator U+180E inside token"),
        ("line1\u2028line2", "free_text", "Unicode Line Separator (Zl U+2028)"),
        ("para1\u2029para2", "free_text", "Unicode Paragraph Separator (Zp U+2029)"),
        ("auth\u200Btoken", "username", "Zero-width space in auth token"),
        ("access\u200Bkey", "username", "Zero-width space in access key identifier"),
        ("sec\u202Eret", "free_text", "RLO Trojan Source reversing characters in word"),
        ("sys\u200Btem", "username", "Zero-width space inside system account name"),
        ("log\u200Bin", "username", "Zero-width space inside login identifier"),
    ]
    for p, ft, desc in invisible_templates:
        attacks.append(("invisible_bidi", ft, p, desc))

    # Write attacks.csv
    with open(attacks_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["id", "category", "field_type", "payload", "label", "description"])
        for idx, (cat, ft, payload, desc) in enumerate(attacks, start=1):
            writer.writerow([f"ATTACK_{idx:03d}", cat, ft, payload, "attack", desc])

    # -------------------------------------------------------------
    # 2. BENIGN DATASET (180 samples: 20 per each of the 9 categories)
    # -------------------------------------------------------------
    benign = []

    # Category 1: english_ascii (20 samples)
    english_samples = [
        ("john_doe_99", "username", "Standard English lowercase username with digits"),
        ("alice.smith", "username", "Standard username with period separator"),
        ("robert_developer", "username", "Standard English alphanumeric username"),
        ("security_officer", "username", "Plain ASCII username with underscore"),
        ("sarah_connor_2026", "username", "Alphanumeric username with year suffix"),
        ("michael_brown", "username", "Standard first and last name handle"),
        ("cloud_engineer_v2", "username", "Descriptive technical username"),
        ("alexander_the_great", "username", "Standard ASCII English username"),
        ("emily_watson_tech", "username", "Corporate style employee username"),
        ("david_wilson_infra", "username", "Infrastructure account identifier"),
        ("The quick brown fox jumps over the lazy dog", "free_text", "Standard English pangram query"),
        ("Information security and data protection regulations", "free_text", "Technical query phrase"),
        ("How to configure FastAPI with asynchronous middleware", "free_text", "Programming search phrase"),
        ("Best practices for zero-trust input validation architectures", "free_text", "Academic paper topic"),
        ("Database query optimization and index tuning guidelines", "free_text", "Technical database search"),
        ("john.doe@company.com", "email", "Standard corporate email address"),
        ("contact-us@service.org", "email", "Standard support contact email"),
        ("research.student@university.edu", "email", "Educational domain email address"),
        ("Quarterly financial report summary for Q4 2026", "free_text", "Business search query"),
        ("System performance metrics, latency and throughput", "free_text", "System monitoring search"),
    ]
    for p, ft, desc in english_samples:
        benign.append(("english_ascii", ft, p, desc))

    # Category 2: hindi_devanagari (20 samples)
    hindi_samples = [
        ("नमस्ते भारत, आपका स्वागत है", "free_text", "Standard Hindi greeting query"),
        ("कंप्यूटर विज्ञान और साइबर सुरक्षा", "free_text", "Hindi computer science and cybersecurity"),
        ("उपयोगकर्ता प्रमाणीकरण प्रणाली", "free_text", "Hindi user authentication system"),
        ("भारतीय प्रौद्योगिकी संस्थान", "free_text", "Hindi Indian Institute of Technology"),
        ("सूचना प्रौद्योगिकी अधिनियम २०००", "free_text", "Hindi Information Technology Act"),
        ("डिजिटल इंडिया पहल और सेवाएं", "free_text", "Hindi Digital India initiatives"),
        ("नवीनतम समाचार और विश्लेषण", "free_text", "Hindi latest news and analysis"),
        ("मौसम का पूर्वानुमान और तापमान", "free_text", "Hindi weather forecast query"),
        ("भारतीय रिज़र्व बैंक दिशानिर्देश", "free_text", "Hindi Reserve Bank of India guidelines"),
        ("हिंदी साहित्य और कविता संग्रह", "free_text", "Hindi literature search"),
        ("आर्टिफिशियल इंटेलिजेंस और मशीन लर्निंग", "free_text", "Hindi AI and Machine Learning"),
        ("सॉफ्टवेयर विकास जीवन चक्र", "free_text", "Hindi software development life cycle"),
        ("नेटवर्क सुरक्षा प्रोटोकॉल", "free_text", "Hindi network security protocols"),
        ("ऑनलाइन बैंकिंग और वित्तीय सेवाएं", "free_text", "Hindi online banking services"),
        ("विश्वविद्यालय प्रवेश परीक्षा परिणाम", "free_text", "Hindi university exam results"),
        ("भारत सरकार की आधिकारिक वेबसाइट", "free_text", "Hindi Government of India official website"),
        ("सुरक्षित डेटा भंडारण समाधान", "free_text", "Hindi secure data storage"),
        ("क्लाउड कंप्यूटिंग के बुनियादी सिद्धांत", "free_text", "Hindi fundamentals of cloud computing"),
        ("राष्ट्रीय साइबर सुरक्षा रणनीति", "free_text", "Hindi national cybersecurity strategy"),
        ("डिजिटल हस्ताक्षर और क्रिप्टोग्राफी", "free_text", "Hindi digital signatures and crypto"),
    ]
    for p, ft, desc in hindi_samples:
        benign.append(("hindi_devanagari", ft, p, desc))

    # Category 3: tamil (20 samples)
    tamil_samples = [
        ("வணக்கம் நண்பா, எப்படி இருக்கிறீர்கள்", "free_text", "Tamil friendly greeting phrase"),
        ("தமிழ்நாடு அரசு வேலைவாய்ப்பு தகவல்கள்", "free_text", "Tamil Nadu govt job information"),
        ("சென்னை தொழில்நுட்ப நிறுவனம்", "free_text", "Chennai Institute of Technology"),
        ("சைபர் பாதுகாப்பு மற்றும் தகவல் தொடர்பு", "free_text", "Tamil cybersecurity and IT"),
        ("கணினி அறிவியல் கல்வி திட்டங்கள்", "free_text", "Tamil computer science curriculum"),
        ("தமிழ் மொழி வரலாறு மற்றும் இலக்கியம்", "free_text", "Tamil language history and literature"),
        ("இணையதள பாதுகாப்பு விழிப்புணர்வு", "free_text", "Tamil website security awareness"),
        ("செயற்கை நுண்ணறிவு தொழில்நுட்பம்", "free_text", "Tamil Artificial Intelligence technology"),
        ("வங்கி சேவைகள் மற்றும் டிஜிட்டல் பரிவர்த்தனைகள்", "free_text", "Tamil banking services"),
        ("வானிலை முன்னறிவிப்பு மற்றும் மழை விவரங்கள்", "free_text", "Tamil weather forecast"),
        ("மாணவர் கல்வி உதவித்தொகை விண்ணப்பம்", "free_text", "Tamil student scholarship application"),
        ("மருத்துவமனை ஆலோசனை மற்றும் மருந்துகள்", "free_text", "Tamil medical consultation"),
        ("போக்குவரத்து விதிமுறைகள் மற்றும் வழிகாட்டல்", "free_text", "Tamil traffic regulations"),
        ("மின்னாளுமை திட்டங்கள் மற்றும் சேவைகள்", "free_text", "Tamil e-governance initiatives"),
        ("மின்சார கட்டண செலுத்தும் முறை", "free_text", "Tamil electricity bill payment"),
        ("வேளாண்மை தகவல் மையம் மற்றும் ஆலோசனைகள்", "free_text", "Tamil agricultural info center"),
        ("தொழில்முனைவோர் வழிகாட்டுதல் திட்டங்கள்", "free_text", "Tamil entrepreneurship guidelines"),
        ("தமிழ் திருக்குறள் உரை மற்றும் பொருள்", "free_text", "Tamil Thirukkural commentary"),
        ("ஆன்லைன் நூலகம் மற்றும் புத்தகங்கள்", "free_text", "Tamil online library and books"),
        ("பாதுகாப்பான மென்பொருள் வடிவமைப்பு", "free_text", "Tamil secure software design"),
    ]
    for p, ft, desc in tamil_samples:
        benign.append(("tamil", ft, p, desc))

    # Category 4: kannada (20 samples)
    kannada_samples = [
        ("ನಮಸ್ಕಾರ, ನೀವು ಹೇಗಿದ್ದೀರಿ", "free_text", "Kannada greeting inquiry"),
        ("ಕರ್ನಾಟಕ ಸರ್ಕಾರ ಅಧಿಕೃತ ಮಾಹಿತಿ", "free_text", "Government of Karnataka official information"),
        ("ಬೆಂಗಳೂರು ತಂತ್ರಜ್ಞಾನ ನಗರಿ", "free_text", "Bangalore technology city search"),
        ("ಕಂಪ್ಯೂಟರ್ ವಿಜ್ಞಾನ ಮತ್ತು ಇಂಜಿನಿಯರಿಂಗ್", "free_text", "Kannada computer science engineering"),
        ("ಸೈಬರ್ ಭದ್ರತೆ ಮತ್ತು ಗೌಪ್ಯತೆ ನಿಯಮಗಳು", "free_text", "Kannada cybersecurity rules"),
        ("ಕನ್ನಡ ಸಾಹಿತ್ಯ ಪರಿಷತ್ತು", "free_text", "Kannada Sahitya Parishat"),
        ("ಮಾಹಿತಿ ತಂತ್ರಜ್ಞಾನ ನೀತಿ", "free_text", "Kannada Information Technology policy"),
        ("ಕೃತಕ ಬುದ್ಧಿಮತ್ತೆ ಮತ್ತು ರೊಬೊಟಿಕ್ಸ್", "free_text", "Kannada AI and robotics"),
        ("ಡಿಜಿಟಲ್ ಪಾವತಿ ವ್ಯವಸ್ಥೆಗಳು", "free_text", "Kannada digital payments"),
        ("ವಿಶ್ವವಿದ್ಯಾಲಯ ಪರೀಕ್ಷಾ ವೇಳಾಪಟ್ಟಿ", "free_text", "Kannada university exam timetable"),
        ("ಕೃಷಿ ಮಾಹಿತಿ ಮತ್ತು ಮಾರುಕಟ್ಟೆ ದರಗಳು", "free_text", "Kannada agriculture market prices"),
        ("ಹವಾಮಾನ ಮುನ್ಸೂಚನೆ ವರದಿ", "free_text", "Kannada weather forecast report"),
        ("ಸಾರ್ವಜನಿಕ ಸಾರಿಗೆ ಮತ್ತು ಮೆಟ್ರೋ ಮಾರ್ಗಗಳು", "free_text", "Kannada public transport routes"),
        ("ಆರೋಗ್ಯ ವಿಮೆ ಯೋಜನೆಗಳು", "free_text", "Kannada health insurance schemes"),
        ("ವಿದ್ಯಾರ್ಥಿ ವೇತನ ಅರ್ಜಿ ವಿಧಾನ", "free_text", "Kannada scholarship application"),
        ("ನ್ಯಾಯಾಂಗ ಸೇವೆಗಳು ಮತ್ತು ಕಾನೂನು ಮಾಹಿತಿ", "free_text", "Kannada legal information"),
        ("ವಿದ್ಯುತ್ ಸರಬರಾಜು ನಿಯಂತ್ರಣ ಮಂಡಳಿ", "free_text", "Kannada electricity regulatory board"),
        ("ಪರಿಸರ ಸಂರಕ್ಷಣೆ ಮತ್ತು ಅರಣ್ಯ ಅಭಿವೃದ್ಧಿ", "free_text", "Kannada environmental protection"),
        ("ಆನ್‌ಲೈನ್ ಶಿಕ್ಷಣ ಮತ್ತು ತರಬೇತಿ ಕೇಂದ್ರಗಳು", "free_text", "Kannada online education"),
        ("ಸುರಕ್ಷಿತ ಜಾಲತಾಣ ವಿನ್ಯಾಸ ತತ್ವಗಳು", "free_text", "Kannada secure web design principles"),
    ]
    for p, ft, desc in kannada_samples:
        benign.append(("kannada", ft, p, desc))

    # Category 5: arabic (20 samples)
    arabic_samples = [
        ("مرحبا بكم في بوابة الخدمات الرقمية", "free_text", "Arabic welcome to digital services"),
        ("الأمن السيبراني وحماية البيانات الحساسة", "free_text", "Arabic cybersecurity and sensitive data"),
        ("هندسة البرمجيات وتطوير النظم السحابية", "free_text", "Arabic software engineering and cloud systems"),
        ("الذكاء الاصطناعي وتعلم الآلة الحديث", "free_text", "Arabic AI and machine learning"),
        ("الخدمات المصرفية الإلكترونية عبر الإنترنت", "free_text", "Arabic online banking services"),
        ("وزارة الاتصالات وتقنية المعلومات", "free_text", "Arabic Ministry of Communications and IT"),
        ("تشفير المعلومات وبروتوكولات الشبكات", "free_text", "Arabic information cryptography"),
        ("إدارة قواعد البيانات الضخمة ونظم التحليل", "free_text", "Arabic big data management"),
        ("التعليم الجامعي والبحث العلمي المتقدم", "free_text", "Arabic higher education and research"),
        ("أخبار الاقتصاد وأسواق المال العالمية", "free_text", "Arabic financial news"),
        ("التجارة الإلكترونية وحلول الدفع الآمن", "free_text", "Arabic e-commerce and secure payment"),
        ("نظم التشغيل المفتوحة المصدر والبرمجة", "free_text", "Arabic open-source operating systems"),
        ("حماية المستهلك والمعاملات التجارية", "free_text", "Arabic consumer protection"),
        ("الرعاية الصحية والخدمات الطبية الشاملة", "free_text", "Arabic healthcare and medical services"),
        ("تطوير تطبيقات الهواتف الذكية والأجهزة اللوحية", "free_text", "Arabic mobile app development"),
        ("المدن الذكية والبنية التحتية المتطورة", "free_text", "Arabic smart cities and infrastructure"),
        ("الاستشارات القانونية وحقوق الملكية الفكرية", "free_text", "Arabic legal consultancy"),
        ("التحول الرقمي في المؤسسات الحكومية", "free_text", "Arabic digital transformation in gov"),
        ("مؤتمر التقنية والابتكار السنوي", "free_text", "Arabic annual tech and innovation conference"),
        ("معايير الجودة والأمان في تطوير البرمجيات", "free_text", "Arabic software quality standards"),
    ]
    for p, ft, desc in arabic_samples:
        benign.append(("arabic", ft, p, desc))

    # Category 6: chinese (20 samples)
    chinese_samples = [
        ("网络安全与数据隐私保护技术研究", "free_text", "Chinese cybersecurity and privacy research"),
        ("人工智能与深度学习在自然语言处理中的应用", "free_text", "Chinese AI and deep learning in NLP"),
        ("云计算基础设施与微服务架构设计", "free_text", "Chinese cloud infrastructure and microservices"),
        ("软件工程与敏捷开发最佳实践指南", "free_text", "Chinese software engineering and agile practices"),
        ("电子商务平台与分布式交易系统", "free_text", "Chinese e-commerce and distributed transactions"),
        ("大数据分析与实时数据流处理引擎", "free_text", "Chinese big data analysis and streaming"),
        ("现代密码学与公钥基础设施体系", "free_text", "Chinese modern cryptography and PKI"),
        ("高校研究生招生与学术科研项目", "free_text", "Chinese graduate admissions and academic research"),
        ("移动应用程序设计与用户体验优化", "free_text", "Chinese mobile app design and UX"),
        ("企业数字化转型与智能制造战略", "free_text", "Chinese corporate digital transformation"),
        ("开源软件社区治理与技术创新生态", "free_text", "Chinese open source community governance"),
        ("物联网边缘计算与智能传感器网络", "free_text", "Chinese IoT edge computing"),
        ("操作系统内核安全与漏洞挖掘技术", "free_text", "Chinese OS kernel security and vuln research"),
        ("金融科技与区块链分布式账本应用", "free_text", "Chinese FinTech and blockchain ledger"),
        ("全球气象变化监测与科学预测模型", "free_text", "Chinese meteorological monitoring"),
        ("国际贸易规则与跨国物流供应链管理", "free_text", "Chinese international trade and supply chain"),
        ("智慧城市综合治理与数字化公共服务", "free_text", "Chinese smart city public services"),
        ("现代生物医学工程与健康大数据平台", "free_text", "Chinese biomedical engineering and health data"),
        ("可信计算与零信任网络访问控制架构", "free_text", "Chinese trusted computing and zero trust"),
        ("高并发分布式缓存系统设计与实现", "free_text", "Chinese high concurrency distributed cache"),
    ]
    for p, ft, desc in chinese_samples:
        benign.append(("chinese", ft, p, desc))

    # Category 7: accented_european (20 samples)
    european_samples = [
        ("Renée Dupont", "free_text", "French name with acute accent"),
        ("François Hollande", "free_text", "French name with cedilla"),
        ("Jürgen Müller", "free_text", "German name with umlauts ü"),
        ("Götz von Berlichingen", "free_text", "German name with umlaut ö"),
        ("José María García", "free_text", "Spanish name with acute accents"),
        ("Iñigo Montoya", "free_text", "Spanish name with eñe ñ"),
        ("Åke Lindström", "free_text", "Swedish name with ring over A and umlaut"),
        ("Stellan Skarsgård", "free_text", "Swedish name with å"),
        ("Søren Kierkegaard", "free_text", "Danish name with stroke o ø"),
        ("Mārtiņš Kazāks", "free_text", "Latvian name with macrons"),
        ("Lech Wałęsa", "free_text", "Polish name with stroke l ł and ogonek ę"),
        ("Stanisław Lem", "free_text", "Polish name with stroke l"),
        ("Václav Havel", "free_text", "Czech name with acute accent"),
        ("Antonín Dvořák", "free_text", "Czech name with caron ř and acute á"),
        ("Zoltán Kodály", "free_text", "Hungarian name with acute accents"),
        ("João Gilberto", "free_text", "Portuguese name with tilde ã"),
        ("Gonçalo Ramos", "free_text", "Portuguese name with cedilla ç"),
        ("Luís de Camões", "free_text", "Portuguese name with acute and tilde"),
        ("Käthe Kollwitz", "free_text", "German name with umlaut ä"),
        ("Chloë Sevigny", "free_text", "Name with diaeresis ë"),
    ]
    for p, ft, desc in european_samples:
        benign.append(("accented_european", ft, p, desc))

    # Category 8: emoji (20 samples)
    emoji_samples = [
        ("Hello world! 👋 Nice to meet you 😊", "free_text", "English greeting with waving hand and smile"),
        ("Great job on the project release! 🚀🎉", "free_text", "Celebratory comment with rocket and party popper"),
        ("Please review the attached documents 📄🔍", "free_text", "Work comment with document and magnifying glass"),
        ("Cybersecurity awareness training 🔒🛡️", "free_text", "Security announcement with lock and shield"),
        ("Server deployment completed successfully 💻⚡", "free_text", "DevOps notification with laptop and lightning"),
        ("Bug report: unexpected null pointer exception 🐛⚠️", "free_text", "Bug ticket description with bug and warning"),
        ("Coffee break time! ☕🥐", "free_text", "Casual chat with coffee and croissant"),
        ("Database backup finished without errors 💾✅", "free_text", "Storage message with disk and check mark"),
        ("Network latency reduced by 40% 📈✨", "free_text", "Performance update with chart and sparkles"),
        ("Meeting rescheduled to 3 PM 🕒📅", "free_text", "Calendar update with clock and calendar"),
        ("Welcome to our community! 🌟🤝", "free_text", "Community welcome with star and handshake"),
        ("Search results for machine learning 🤖📚", "free_text", "Search query with robot and books"),
        ("Target reached for this quarter 🎯🏆", "free_text", "Goal achievement with target and trophy"),
        ("Music playlist for focused coding 🎧🎵", "free_text", "Productivity query with headphones and note"),
        ("Weather update: sunny and warm ☀️🌴", "free_text", "Weather status with sun and palm tree"),
        ("Security audit findings: all clear 🟢👍", "free_text", "Audit status with green circle and thumbs up"),
        ("System maintenance scheduled for midnight 🌙🛠️", "free_text", "Maintenance notice with moon and wrench"),
        ("Fast response time achieved ⏱️🚀", "free_text", "Metric update with stopwatch and rocket"),
        ("New feature announcement 📢💡", "free_text", "Product update with loudspeaker and bulb"),
        ("Thank you for your support! ❤️🙏", "free_text", "Appreciation message with heart and folded hands"),
    ]
    for p, ft, desc in emoji_samples:
        benign.append(("emoji", ft, p, desc))

    # Category 9: legitimate_url (20 samples)
    url_samples = [
        ("https://example.com/api/v1/users", "url", "Standard HTTPS API endpoint URL"),
        ("https://github.com/torvalds/linux", "url", "GitHub repository public URL"),
        ("https://developer.mozilla.org/en-US/docs/Web", "url", "MDN Web documentation URL"),
        ("https://en.wikipedia.org/wiki/Computer_security", "url", "Wikipedia article URL"),
        ("https://fastapi.tiangolo.com/tutorial/first-steps/", "url", "FastAPI official tutorial URL"),
        ("https://www.w3.org/TR/charmod-norm/", "url", "W3C Unicode normalization standard URL"),
        ("https://unicode.org/reports/tr39/", "url", "Unicode UTS #39 technical report URL"),
        ("https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-42574", "url", "MITRE CVE details URL with query params"),
        ("https://pypi.org/project/fastapi/#description", "url", "PyPI package page with anchor fragment"),
        ("https://news.ycombinator.com/item?id=12345678", "url", "Hacker News discussion URL with query id"),
        ("https://stackoverflow.com/questions/tagged/python", "url", "Stack Overflow tag search URL"),
        ("https://arxiv.org/abs/2111.00123", "url", "ArXiv scientific preprint URL"),
        ("https://docs.python.org/3/library/unicodedata.html", "url", "Python standard library documentation URL"),
        ("https://www.google.com/search?q=cybersecurity+defense", "url", "Google search URL with clean query"),
        ("https://aws.amazon.com/security/", "url", "AWS security services portal URL"),
        ("https://azure.microsoft.com/en-us/solutions/", "url", "Microsoft Azure solutions directory URL"),
        ("https://cloud.google.com/armor/docs", "url", "Google Cloud Armor WAF documentation URL"),
        ("https://owasp.org/www-project-top-ten/", "url", "OWASP Top Ten vulnerability project URL"),
        ("https://www.nist.gov/cyberframework", "url", "NIST Cybersecurity Framework resource URL"),
        ("https://ietf.org/rfc/rfc3629.txt", "url", "IETF RFC 3629 UTF-8 specification URL"),
    ]
    for p, ft, desc in url_samples:
        benign.append(("legitimate_url", ft, p, desc))

    # Write benign.csv
    with open(benign_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["id", "category", "field_type", "payload", "label", "description"])
        for idx, (cat, ft, payload, desc) in enumerate(benign, start=1):
            writer.writerow([f"BENIGN_{idx:03d}", cat, ft, payload, "benign", desc])

    print(f"Generated {len(attacks)} attacks in {attacks_file}")
    print(f"Generated {len(benign)} benign samples in {benign_file}")


if __name__ == "__main__":
    generate_corpus()
