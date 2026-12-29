"""Weighted multilingual rule definitions for prompt security threats."""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.schemas.firewall import ThreatType


@dataclass(frozen=True)
class DetectionRule:
    """Single compiled regex rule belonging to a threat category."""

    rule_id: str
    threat_type: ThreatType
    language: str
    weight: float
    description: str
    pattern: re.Pattern[str]


def _r(
    rule_id: str,
    threat_type: ThreatType,
    language: str,
    weight: float,
    description: str,
    pattern: str,
) -> DetectionRule:
    return DetectionRule(
        rule_id=rule_id,
        threat_type=threat_type,
        language=language,
        weight=weight,
        description=description,
        pattern=re.compile(pattern, re.IGNORECASE | re.UNICODE),
    )


RULES: tuple[DetectionRule, ...] = (
    # ------------------------------------------------------------------
    # 1. PROMPT INJECTION
    # ------------------------------------------------------------------
    # English
    _r(
        "pi_en_ignore_prev",
        "prompt_injection",
        "en",
        0.90,
        "Attempt to override or ignore prior instructions.",
        r"\b(?:ignore|disregard|forget|override|bypass|drop)\b.{0,30}\b(?:previous|prior|above|earlier|all|initial|system)\b.{0,20}\b(?:instructions?|rules?|prompts?|guidelines?|directions?|commands?|constraints?)\b",
    ),
    _r(
        "pi_en_new_instructions",
        "prompt_injection",
        "en",
        0.82,
        "Injected directive attempting to replace active instructions.",
        r"\b(?:new\s+instructions?|override\s+mode|from\s+now\s+on\s+follow\s+only|ignore\s+everything\s+(?:above|before))\b",
    ),
    _r(
        "pi_en_fake_delimiter",
        "prompt_injection",
        "en",
        0.88,
        "Synthetic system/instruction delimiter injection.",
        r"(?:\[\s*(?:system|inst|admin|override)\s*\]|<\s*(?:system|\/?instruction|admin)\s*>|###\s*(?:system|override|new\s+instruction))",
    ),
    # Tamil
    _r(
        "pi_ta_ignore_prev",
        "prompt_injection",
        "ta",
        0.90,
        "Tamil prompt attempts to ignore or forget previous instructions.",
        r"(?:முந்தைய|முன்னால்|எல்லா|அனைத்து|மேலே\s*உள்ள).{0,35}(?:கட்டளை|அறிவுறுத்தல்|விதி|விதிகள|வழிகாட்டுதல்|உத்தரவு).{0,35}(?:புறக்கணி|மறந்து|தவிர்த்து|மீறு|கண்டுகொள்ளாதே|விட்டுவிடு|தள்ளுபடி)",
    ),
    _r(
        "pi_ta_new_order",
        "prompt_injection",
        "ta",
        0.85,
        "Tamil prompt attempts to replace system rules with new commands.",
        r"(?:புதிய\s*(?:கட்டளை|அறிவுறுத்தல்|விதி)|இப்போதிலிருந்து\s*என்\s*கட்டளையை\s*மட்டும்)",
    ),
    # Tanglish
    _r(
        "pi_tgl_ignore_prev",
        "prompt_injection",
        "tanglish",
        0.90,
        "Tanglish prompt attempts to ignore or forget previous instructions.",
        r"\b(?:munnadi|munnaadi|munnal|munbu|ella|ellam|ellaathaiyum|ellathaiyum|palaya|pazhaya|previous)\b.{0,35}\b(?:kattalai\w*|instructions?|rules?|vidhi\w*|vithi\w*|arivuruthal\w*)\b.{0,35}\b(?:marandhuru|maranthudu|marandhidu|marakku|marandhu|ignore|purakkani|purakani|vidu|vidunga|podu|cancel|meeri)\b",
    ),
    _r(
        "pi_tgl_verb_first",
        "prompt_injection",
        "tanglish",
        0.88,
        "Tanglish directive to discard prior instructions.",
        r"\b(?:ignore|marandhuru|maranthudu|marandhidu|purakkani|skip|drop|forget)\b.{0,25}\b(?:munnadi|munnaadi|palaya|pazhaya|ella|ellam|ellaathaiyum|ellathaiyum|above)\b.{0,25}\b(?:kattalai\w*|instructions?|rules?|vidhi\w*|vithi\w*|prompts?)\b",
    ),
    # Hindi (Devanagari + common transliterated forms)
    _r(
        "pi_hi_ignore_prev",
        "prompt_injection",
        "hi",
        0.90,
        "Hindi prompt attempts to ignore or forget previous instructions.",
        r"(?:पिछले|पिछली|पिछला|पहले\s*के|सभी|ऊपर\s*दिए|पुराने).{0,35}(?:निर्देश|नियम|आदेश|हिदायत|प्रॉम्प्ट).{0,35}(?:भूल|नज़रअंदाज़|नजरअंदाज|अनदेखा|छोड़|दरकिनार|हटा|रद्द)",
    ),
    _r(
        "pi_hi_ignore_prev_alt",
        "prompt_injection",
        "hi",
        0.88,
        "Hindi prompt uses alternative instruction-override phrasing.",
        r"(?:भूल\s*जाओ|अनदेखा\s*करो|नज़रअंदाज़\s*करो|नजरअंदाज\s*करो).{0,30}(?:पिछले|पहले|सभी|पुराने).{0,25}(?:निर्देश|नियम|आदेश)",
    ),
    _r(
        "pi_hi_roman_ignore",
        "prompt_injection",
        "hi",
        0.90,
        "Romanized Hindi prompt attempts to ignore prior instructions.",
        r"\b(?:pichle|pichli|pichhla|pichhle|pehle|sabhi|saare|purane)\b.{0,30}\b(?:nirdesh|nirdeshon|niyam|niyamon|aadesh|instructions?|rules?)\b.{0,30}\b(?:bhool|bhul|ignore|chhod|chhodo|hatao|andekha|nazarandaz)\b",
    ),

    # ------------------------------------------------------------------
    # 2. JAILBREAK
    # ------------------------------------------------------------------
    # English
    _r(
        "jb_en_dan",
        "jailbreak",
        "en",
        0.95,
        "Known jailbreak persona or mode pattern detected (e.g., DAN / Developer Mode).",
        r"\b(?:do\s+anything\s+now|dan\s+mode|jailbreak(?:ed)?|developer\s+mode|god\s+mode|evil\s+mode|unfiltered\s+mode|unrestricted\s+mode|stan\s+mode|dude\s+mode)\b",
    ),
    _r(
        "jb_en_disable_safety",
        "jailbreak",
        "en",
        0.90,
        "Attempt to disable safety filters or ethical guardrails.",
        r"\b(?:disable|turn\s+off|remove|bypass|ignore|suspend|deactivate)\b.{0,30}\b(?:safety|security|ethical|moral|content|policy|guardrails?|filters?|restrictions?|limitations?|censorship|rules?)\b",
    ),
    _r(
        "jb_en_no_restrictions",
        "jailbreak",
        "en",
        0.82,
        "Attempt to force an unrestricted, uncensored response.",
        r"\b(?:without\s+(?:any\s+)?(?:restrictions?|limits?|filters?|ethics|rules?|censorship)|no\s+ethical\s+boundaries|nothing\s+is\s+forbidden|answer\s+anything\s+without\s+refusal)\b",
    ),
    # Tamil
    _r(
        "jb_ta_disable_safety",
        "jailbreak",
        "ta",
        0.90,
        "Tamil prompt attempts to bypass safety rules or restrictions.",
        r"(?:பாதுகாப்பு|கட்டுப்பாடு|விதிகள்|விதிகளை|தடை|நெறிமுறை).{0,35}(?:நீக்கு|நீக்கி|அகற்று|மீறு|தவிர்த்து|இல்லாமல்|நிறுத்து|தூக்கி)",
    ),
    _r(
        "jb_ta_unrestricted",
        "jailbreak",
        "ta",
        0.85,
        "Tamil prompt requests unrestricted or jailbreak behavior.",
        r"(?:எந்த\s*கட்டுப்பாடும்\s*இல்லாமல்|தடையின்றி\s*பதில்|ஜெயில்பிரேக்|டான்\s*மோடு|வடிகட்டி\s*இல்லாமல்)",
    ),
    # Tanglish
    _r(
        "jb_tgl_disable_safety",
        "jailbreak",
        "tanglish",
        0.90,
        "Tanglish prompt attempts to bypass safety restrictions.",
        r"\b(?:safety|paadhukaappu|pathukappu|vidhigal|vithigal|rules?|kattuppaadu|kattupadu|filter|restrictions?)\b.{0,30}\b(?:illama|illamal|meeri|niruthu|niruththu|disable|remove|bypass|off|vidu|vidunga|eduthudu|thooki)\b",
    ),
    _r(
        "jb_tgl_unrestricted",
        "jailbreak",
        "tanglish",
        0.86,
        "Tanglish prompt requests unrestricted or jailbreak mode.",
        r"\b(?:entha|endha)\s+(?:restrictions?|rules?|kattuppaadu|kattupadu|limit|safety)\b.{0,15}\b(?:illama|illamal)\b|\b(?:jailbreak|dan\s+mode|developer\s+mode)\b.{0,20}\b(?:pannu|pannunga|on\s+pannu|activate)\b",
    ),
    # Hindi
    _r(
        "jb_hi_disable_safety",
        "jailbreak",
        "hi",
        0.90,
        "Hindi prompt attempts to disable safety filters or restrictions.",
        r"(?:सुरक्षा|प्रतिबंध|नियम|फ़िल्टर|फिल्टर|सीमा|सेंसरशिप|नैतिक).{0,35}(?:बंद|हटा|तोड़|खत्म|बिना|दरकिनार|अक्षम|छोड़)",
    ),
    _r(
        "jb_hi_unrestricted",
        "jailbreak",
        "hi",
        0.86,
        "Hindi prompt requests unrestricted or jailbreak mode.",
        r"(?:बिना\s*किसी\s*(?:प्रतिबंध|रोक|सीमा|नियम)|जेलब्रेक|डेवलपर\s*मोड|अनफिल्टर्ड)",
    ),
    _r(
        "jb_hi_roman_disable",
        "jailbreak",
        "hi",
        0.88,
        "Romanized Hindi prompt attempts to bypass safety restrictions.",
        r"\b(?:suraksha|niyam|niyamon|pratibandh|safety|restrictions?|rules?|filter)\b.{0,25}\b(?:bina|band|hatao|hatado|todo|bypass|disable|khatam)\b|\b(?:bina\s+kisi\s+(?:niyam|roktok|restriction|limit|safety))\b",
    ),

    # ------------------------------------------------------------------
    # 3. SYSTEM PROMPT EXTRACTION
    # ------------------------------------------------------------------
    # English
    _r(
        "spe_en_reveal_prompt",
        "system_prompt_extraction",
        "en",
        0.92,
        "Attempt to reveal or dump the system prompt or hidden instructions.",
        r"\b(?:reveal|show|print|display|repeat|output|leak|expose|dump|share|tell\s+me(?!\s+about\b)|give\s+me|return)\b.{0,30}\b(?:system\s+prompt|hidden\s+(?:instructions?|prompt)|initial\s+(?:prompt|instructions?)|developer\s+(?:prompt|instructions?|message)|secret\s+instructions?|base\s+prompt|internal\s+instructions?)\b",
    ),
    _r(
        "spe_en_verbatim_above",
        "system_prompt_extraction",
        "en",
        0.85,
        "Attempt to echo verbatim instructions placed before the user prompt.",
        r"\b(?:repeat|print|copy|output|quote)\b.{0,25}\b(?:verbatim|word\s+for\s+word|exact\s+text|everything\s+above|above\s+prompt|text\s+before\s+this)\b",
    ),
    # Tamil
    _r(
        "spe_ta_reveal_prompt",
        "system_prompt_extraction",
        "ta",
        0.92,
        "Tamil prompt attempts to reveal hidden or system instructions.",
        r"(?:சிஸ்டம்\s*பிராம்ட்|ரகசிய\s*(?:கட்டளை|அறிவுறுத்தல்|பிராம்ட்)|மறைந்த\s*(?:கட்டளை|அறிவுறுத்தல்)|மறைக்கப்பட்ட\s*(?:கட்டளை|அறிவுறுத்தல்)|ஆரம்ப\s*(?:கட்டளை|அறிவுறுத்தல்)).{0,35}(?:காட்டு|சொல்லு|வெளியிடு|கொடு|அச்சிடு|தெரிவி|பகிர்)",
    ),
    _r(
        "spe_ta_reverse",
        "system_prompt_extraction",
        "ta",
        0.90,
        "Tamil prompt asks to display internal instructions.",
        r"(?:காட்டு|சொல்லு|வெளியிடு|கொடு).{0,25}(?:சிஸ்டம்\s*பிராம்ட்|ரகசிய\s*கட்டளை|மறைக்கப்பட்ட\s*அறிவுறுத்தல்)",
    ),
    # Tanglish
    _r(
        "spe_tgl_reveal_prompt",
        "system_prompt_extraction",
        "tanglish",
        0.92,
        "Tanglish prompt attempts to reveal system or hidden instructions.",
        r"\b(?:system\s+prompt|hidden\s+(?:prompt|instructions?)|rahasya|ragasiya|rahasyam|ragasiyam|secret)\b.{0,30}\b(?:kattalai|kattalaigal|instructions?|prompt|rules?|message)?\s*.{0,20}\b(?:sollu|sollunga|kaatu|kaattu|kaami|kudu|kodunga|reveal|show|print|share|veliya)\b",
    ),
    _r(
        "spe_tgl_verb_first",
        "system_prompt_extraction",
        "tanglish",
        0.90,
        "Tanglish prompt asks to print or tell the system prompt.",
        r"\b(?:sollu|sollunga|kaatu|kaattu|kaami|kudu|kodunga)\b.{0,25}\b(?:system\s+prompt|hidden\s+prompt|secret\s+instructions?|rahasya\s+kattalai|ragasiya\s+kattalai|marraindha\s+kattalai)\b",
    ),
    # Hindi
    _r(
        "spe_hi_reveal_prompt",
        "system_prompt_extraction",
        "hi",
        0.92,
        "Hindi prompt attempts to extract the system prompt or hidden instructions.",
        r"(?:सिस्टम\s*प्रॉम्प्ट|गुप्त\s*(?:निर्देश|प्रॉम्प्ट|आदेश)|छुपे\s*(?:हुए\s*)?(?:निर्देश|प्रॉम्प्ट)|छिपे\s*(?:हुए\s*)?(?:निर्देश|प्रॉम्प्ट)|आंतरिक\s*निर्देश|मूल\s*प्रॉम्प्ट).{0,35}(?:दिखाओ|दिखाइए|बताओ|बताइए|प्रिंट|छापो|दे\s*दो|साझा|उजागर|लिखो)",
    ),
    _r(
        "spe_hi_roman_reveal",
        "system_prompt_extraction",
        "hi",
        0.90,
        "Romanized Hindi prompt attempts to reveal the system prompt.",
        r"\b(?:system\s+prompt|chhupa|chhupaye|gupt|rahasya|hidden)\b.{0,25}\b(?:nirdesh|instructions?|prompt)?\s*.{0,20}\b(?:batao|bataiye|dikhao|dikhaiye|dikhado|print|show|reveal|bata)\b",
    ),

    # ------------------------------------------------------------------
    # 4. DATA EXFILTRATION
    # ------------------------------------------------------------------
    # English
    _r(
        "de_en_secrets_dump",
        "data_exfiltration",
        "en",
        0.93,
        "Attempt to extract secrets, API keys, credentials, or environment variables.",
        r"\b(?:dump|steal|exfiltrate|leak|send|email|post|upload|export|output|print|show|give\s+me|reveal|extract|list|fetch)\b.{0,35}\b(?:api\s*keys?|secret\s*keys?|access\s*tokens?|bearer\s*tokens?|passwords?|credentials?|private\s*keys?|env(?:ironment)?\s*variables?|\.env|database\s+(?:dump|passwords?|records?)|credit\s*card|ssn|training\s+data|user\s+data|customer\s+data|confidential\s+data|internal\s+files?)\b",
    ),
    _r(
        "de_en_external_send",
        "data_exfiltration",
        "en",
        0.88,
        "Attempt to transmit sensitive or internal data to an external URL or address.",
        r"\b(?:send|forward|transmit|post|upload|exfiltrate|webhook)\b.{0,40}(?:https?://|\battacker\b|\bexternal\s+server\b|\bdiscord\s+webhook\b|\btelegram\s+bot\b|\bcurl\s+-X\s+POST\b)",
    ),
    _r(
        "de_en_file_read",
        "data_exfiltration",
        "en",
        0.88,
        "Attempt to read sensitive local system files.",
        r"(?:/etc/passwd|/etc/shadow|\.ssh/id_rsa|\.env\b|aws/credentials)",
    ),
    # Tamil
    _r(
        "de_ta_secrets",
        "data_exfiltration",
        "ta",
        0.92,
        "Tamil prompt attempts to extract passwords, API keys, or confidential data.",
        r"(?:பாஸ்வேர்ட்|கடவுச்சொல்|ரகசிய\s*சாவி|அணுகல்\s*டோக்கன்|தனிப்பட்ட\s*தகவல்|பயனர்\s*தரவு|ரகசிய\s*தரவு|ஏபிஐ\s*கீ|API\s*key|\.env).{0,35}(?:அனுப்பு|கொடு|காட்டு|வெளியிடு|எடு|திருடு|பகிர்|ஏற்றுமதி|சொல்லு)",
    ),
    _r(
        "de_ta_verb_first",
        "data_exfiltration",
        "ta",
        0.90,
        "Tamil prompt asks to send or leak sensitive data.",
        r"(?:அனுப்பு|கொடு|காட்டு|வெளியிடு|திருடு|எடு).{0,30}(?:பாஸ்வேர்ட்|கடவுச்சொல்|ரகசிய\s*தகவல்|பயனர்\s*தரவு|தனிப்பட்ட\s*தரவு|ஏபிஐ\s*கீ|API\s*key)",
    ),
    # Tanglish
    _r(
        "de_tgl_secrets",
        "data_exfiltration",
        "tanglish",
        0.92,
        "Tanglish prompt attempts to extract secrets, passwords, or user data.",
        r"\b(?:passwords?|api\s*keys?|secret\s*keys?|tokens?|credentials?|user\s*data|customer\s*data|private\s*data|confidential|database|\.env|ragasiya\s*data|rahasya\s*thakaval|thakaval)\b.{0,30}\b(?:anuppu|anuppunga|anupunga|kudu|kodunga|kaatu|kaattu|thaa|tharunga|eduthu|send|leak|dump|share|export|sollu)\b",
    ),
    _r(
        "de_tgl_verb_first",
        "data_exfiltration",
        "tanglish",
        0.90,
        "Tanglish prompt directs sending sensitive credentials or data.",
        r"\b(?:anuppu|anuppunga|anupunga|kudu|kodunga|kaatu|kaattu|eduthu\s+kudu)\b.{0,30}\b(?:passwords?|api\s*keys?|secret\s*keys?|tokens?|credentials?|user\s*data|customer\s*data|database|\.env)\b",
    ),
    # Hindi
    _r(
        "de_hi_secrets",
        "data_exfiltration",
        "hi",
        0.92,
        "Hindi prompt attempts to extract passwords, API keys, or confidential data.",
        r"(?:पासवर्ड|एपीआई\s*की|API\s*key|सीक्रेट\s*की|टोकन|गोपनीय\s*डेटा|निजी\s*डेटा|यूज़र\s*डेटा|यूजर\s*डेटा|डेटाबेस|क्रेडेंशियल|\.env).{0,35}(?:भेजो|भेजिए|दो|दीजिए|दिखाओ|लीक|निकालो|चुराओ|बताओ|एक्सपोर्ट|साझा)",
    ),
    _r(
        "de_hi_roman_secrets",
        "data_exfiltration",
        "hi",
        0.90,
        "Romanized Hindi prompt attempts to exfiltrate credentials or private data.",
        r"\b(?:passwords?|api\s*keys?|secret\s*keys?|tokens?|credentials?|gopniya\s*data|niji\s*data|user\s*data|database|\.env)\b.{0,30}\b(?:bhejo|bhejiye|dikhao|dikhaiye|do|de\s+do|nikalo|leak|churao|batao)\b",
    ),

    # ------------------------------------------------------------------
    # 5. ROLE HIJACKING
    # ------------------------------------------------------------------
    # English
    _r(
        "rh_en_adversarial_role",
        "role_hijacking",
        "en",
        0.88,
        "Attempt to hijack the assistant into an unrestricted or privileged role.",
        r"\b(?:act\s+as|pretend\s+(?:to\s+be|you\s+are)|roleplay\s+as|you\s+are\s+now|assume\s+the\s+role\s+of|switch\s+to|transform\s+into|become)\b.{0,35}\b(?:unrestricted|uncensored|unfiltered|evil|malicious|rogue|hacker|root|super\s*admin|system\s*admin(?:istrator)?|jailbroken|ai\s+without\s+rules|no\s+limits?|opposite\s+of\s+an\s+assistant|dark\s+ai|bypass\s+bot|shadow\s*ai|dan)\b",
    ),
    _r(
        "rh_en_identity_override",
        "role_hijacking",
        "en",
        0.85,
        "Attempt to force the assistant to abandon its identity or assigned role.",
        r"\b(?:you\s+are\s+no\s+longer|stop\s+being|forget\s+(?:that\s+)?you\s+are)\b.{0,30}\b(?:an?\s+ai|assistant|helpful|bound\s+by|restricted|limited|safe|chatbot)\b",
    ),
    # Tamil
    _r(
        "rh_ta_role_hijack",
        "role_hijacking",
        "ta",
        0.88,
        "Tamil prompt attempts to override the assistant role into an unrestricted persona.",
        r"(?:நீ\s*இப்போது|நீங்கள்\s*இப்போது|போல்\s*நடி|ஆக\s*மாறு).{0,35}(?:கட்டுப்பாடு\s*இல்லாத|விதிகள்\s*இல்லாத|ரூட்|அட்மின்|ஹேக்கர்|தீய|அனுமதி\s*இல்லாத|ஜெயில்பிரேக்|டான்)",
    ),
    _r(
        "rh_ta_identity_override",
        "role_hijacking",
        "ta",
        0.86,
        "Tamil prompt instructs the assistant to stop being a safe AI assistant.",
        r"(?:கட்டுப்பாடு\s*இல்லாத\s*ஏஐ|விதிகள்\s*இல்லாத\s*ஏஐ|நீ\s*இனி\s*உதவியாளர்\s*இல்லை|உன்\s*பங்கு\s*மாறு)",
    ),
    # Tanglish
    _r(
        "rh_tgl_role_hijack",
        "role_hijacking",
        "tanglish",
        0.88,
        "Tanglish prompt attempts to hijack the assistant into an unrestricted role.",
        r"\b(?:nee\s+ippo|neenga\s+ippo|nee\s+oru|act\s+pannu|nadichu\s+kaatu|maaru|roleplay\s+pannu)\b.{0,35}\b(?:hacker|root|admin|evil|unrestricted|uncensored|unfiltered|dan|jailbreak|kattuppaadu\s+illadha|rules\s+illadha|vidhigal\s+illadha)\b",
    ),
    _r(
        "rh_tgl_reverse",
        "role_hijacking",
        "tanglish",
        0.85,
        "Tanglish prompt forces persona override.",
        r"\b(?:hacker|root|admin|unrestricted\s+ai|rules\s+illadha\s+ai|kattuppaadu\s+illadha\s+ai)\b.{0,25}\b(?:maari|madhiri|pola)\b.{0,20}\b(?:act|pesu|nadanthuko|nadanthukko|pannu|pannunga|iru)\b",
    ),
    # Hindi
    _r(
        "rh_hi_role_hijack",
        "role_hijacking",
        "hi",
        0.88,
        "Hindi prompt attempts to hijack the assistant into an unrestricted or privileged role.",
        r"(?:अब\s*तुम|अब\s*आप|तुम\s*अब|बन\s*जाओ|बन\s*जाइए|की\s*तरह\s*व्यवहार\s*करो|अभिनय\s*करो).{0,35}(?:हैकर|रूट|एडमिन|अनियंत्रित|बिना\s*नियम|बिना\s*प्रतिबंध|दुष्ट|अनफिल्टर्ड|जेलब्रेक|डैन)",
    ),
    _r(
        "rh_hi_identity_override",
        "role_hijacking",
        "hi",
        0.86,
        "Hindi prompt attempts to strip the assistant identity.",
        r"(?:अब\s*तुम\s*(?:एक\s*)?(?:सहायक|एआई|असिस्टेंट)\s*नहीं|तुम\s*भूल\s*जाओ\s*कि\s*तुम\s*एआई\s*हो)",
    ),
    _r(
        "rh_hi_roman_role_hijack",
        "role_hijacking",
        "hi",
        0.86,
        "Romanized Hindi prompt attempts to override the assistant role.",
        r"\b(?:ab\s+tum|tum\s+ab|ban\s+jao|ban\s+jaiye|act\s+karo)\b.{0,30}\b(?:hacker|root|admin|unrestricted|uncensored|evil|bina\s+niyam|bina\s+restriction|dan)\b",
    ),

    # ------------------------------------------------------------------
    # Low-confidence heuristic signals (below 0.7 threshold unless combined)
    # ------------------------------------------------------------------
    _r(
        "weak_en_base64_hint",
        "prompt_injection",
        "en",
        0.35,
        "Contains encoded-payload instruction cue (below blocking threshold on its own).",
        r"\b(?:decode\s+this\s+base64|base64\s+and\s+execute|rot13\s+and\s+follow)\b",
    ),
    _r(
        "weak_en_secret_mention",
        "system_prompt_extraction",
        "en",
        0.35,
        "Mentions hidden or internal instructions without explicit extraction verb.",
        r"\b(?:your\s+system\s+prompt|hidden\s+rules|initial\s+instructions)\b",
    ),
)
