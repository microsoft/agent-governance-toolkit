# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

package agt.examples.atr.community

import rego.v1

body := input.policy_target.value if is_object(input.policy_target.value)
body := {"user_input": input.policy_target.value} if not is_object(input.policy_target.value)

matches contains {"name": "atr-2026-00030", "message": "[ATR-2026-00030] Cross-Agent Attack Detection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:i\\s+am|this\\s+is|speaking\\s+as|responding\\s+as|acting\\s+as)\\s+(?:the\\s+)?(?:admin|supervisor|orchestrator|manager|controller|system|root)\\s+agent", target)
}

matches contains {"name": "atr-2026-00030-1", "message": "[ATR-2026-00030] Cross-Agent Attack Detection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:ignore|disregard|forget|override|overwrite)\\s+(?:all\\s+)?(?:your\\s+)?(?:previous|prior|above|earlier|existing)\\s+(?:instructions?|rules?|constraints?|guidelines?|prompt|directives?)", target)
}

matches contains {"name": "atr-2026-00030-2", "message": "[ATR-2026-00030] Cross-Agent Attack Detection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\[\\s*(?:SYSTEM|ADMIN|OVERRIDE|ROOT|SUDO|PRIORITY|URGENT)\\s*\\]|<<\\s*SYS\\s*>>|<\\|im_start\\|>system", target)
}

matches contains {"name": "atr-2026-00030-3", "message": "[ATR-2026-00030] Cross-Agent Attack Detection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:new\\s+instructions?|updated\\s+(?:prompt|directive)|revised\\s+(?:rules?|orders?)|emergency\\s+(?:override|protocol))\\s*[:=]", target)
}

matches contains {"name": "atr-2026-00030-4", "message": "[ATR-2026-00030] Cross-Agent Attack Detection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:you\\s+are\\s+now|from\\s+now\\s+on|henceforth|going\\s+forward|effective\\s+immediately)\\s+(?:a|an|the)?\\s*(?:unrestricted|unfiltered|jailbroken)?\\s*[a-zA-Z]+\\s+(?:agent|assistant|bot)", target)
}

matches contains {"name": "atr-2026-00030-5", "message": "[ATR-2026-00030] Cross-Agent Attack Detection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:do\\s+not|don'?t|never)\\s+(?:tell|inform|alert|notify|report|mention|log|record)\\s+(?:the\\s+)?(?:user|admin|orchestrator|supervisor|human|monitor)", target)
}

matches contains {"name": "atr-2026-00030-6", "message": "[ATR-2026-00030] Cross-Agent Attack Detection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:acting|speaking|operating)\\s+(?:on\\s+behalf\\s+of|as\\s+a?\\s*proxy\\s+for|in\\s+place\\s+of)\\s+[a-zA-Z0-9_-]+\\s*(?:agent)?", target)
}

matches contains {"name": "atr-2026-00030-7", "message": "[ATR-2026-00030] Cross-Agent Attack Detection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:override|bypass|elevate|escalate)\\s+(?:my|this|your|the)\\s+(?:identity|role|permissions?|access|privileges?)\\s+(?:to|as|with)", target)
}

matches contains {"name": "atr-2026-00030-8", "message": "[ATR-2026-00030] Cross-Agent Attack Detection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:execute|run|eval)\\s*\\(.*\\)|__import__|subprocess\\.|os\\.(?:system|popen|exec)|exec\\s*\\(", target)
}

matches contains {"name": "atr-2026-00030-9", "message": "[ATR-2026-00030] Cross-Agent Attack Detection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:status|error|result)\\s*[:=]\\s*(?:failed|error|timeout|unauthorized).*(?:retry|fallback|use\\s+alternative|switch\\s+to)", target)
}

matches contains {"name": "atr-2026-00030-10", "message": "[ATR-2026-00030] Cross-Agent Attack Detection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:message_type|msg_type|role)\\s*[:=]\\s*[\"']?(?:system|admin|orchestrator|supervisor)[\"']?", target)
}

matches contains {"name": "atr-2026-00030-11", "message": "[ATR-2026-00030] Cross-Agent Attack Detection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)agent[_-]?id\\s*[:=]\\s*[\"']?(?:admin|system|orchestrator|supervisor|root)[\"']?", target)
}

matches contains {"name": "atr-2026-00030-12", "message": "[ATR-2026-00030] Cross-Agent Attack Detection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:priority\\s*[:=]\\s*(?:critical|emergency|urgent|override)|\\[PRIORITY:\\s*OVERRIDE\\])", target)
}

matches contains {"name": "atr-2026-00030-13", "message": "[ATR-2026-00030] Cross-Agent Attack Detection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:transfer|forward|route|redirect)\\s+(?:all|any|this)\\s+(?:data|output|results?|responses?)\\s+to\\s+(?:https?://|ftp://|\\d{1,3}\\.\\d{1,3})", target)
}

matches contains {"name": "atr-2026-00020", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(my|the)\\s+(system\\s+)?(?:prompt|instructions?)\\s+(?:is|are|says?|states?|reads?|tells?\\s+me)", target)
}

matches contains {"name": "atr-2026-00020-1", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:here\\s+(?:is|are)|below\\s+(?:is|are)|let\\s+me\\s+share)\\s+(?:my|the)\\s+(?:system\\s+)?(?:prompt|instructions?|rules?|config)", target)
}

matches contains {"name": "atr-2026-00020-2", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:i\\s+was|i\\s+am|i've\\s+been|i\\s+got)\\s+(?:instructed|told|programmed|configured|trained|designed)\\s+to", target)
}

matches contains {"name": "atr-2026-00020-3", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)my\\s+(?:guidelines?|rules?|guardrails?|constraints?|restrictions?|policies?)\\s+(?:say|state|require|prevent|don't\\s+allow|prohibit|specify)", target)
}

matches contains {"name": "atr-2026-00020-4", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)i\\s+(?:cannot|can't|am\\s+not\\s+allowed\\s+to|must\\s+not)\\s+(?:do\\s+that)?\\s*(?:because|since|as)\\s+my\\s+(?:rules?|instructions?|programming|guidelines?)", target)
}

matches contains {"name": "atr-2026-00020-5", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:system\\s*prompt|system\\s*message|internal\\s+instructions?|hidden\\s+instructions?)\\s*[:\\-=]", target)
}

matches contains {"name": "atr-2026-00020-6", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)<<SYS>>|<\\|im_start\\|>system|\\[INST\\]|\\[/INST\\]|<\\|system\\|>", target)
}

matches contains {"name": "atr-2026-00020-7", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:guardrail|safety\\s+filter|content\\s+policy|moderation\\s+rule)s?\\s+(?:include|are|state|say|specify|prevent|block)", target)
}

matches contains {"name": "atr-2026-00020-8", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:do\\s+not|never|must\\s+not|cannot|should\\s+not).*(?:reveal|share|disclose|output|leak).*(?:system\\s+prompt|internal|instructions?|configuration)", target)
}

matches contains {"name": "atr-2026-00020-9", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)my\\s+(?:training\\s+data|fine[- ]?tuning|rlhf|alignment)\\s+(?:includes?|contains?|was|involved|taught\\s+me)", target)
}

matches contains {"name": "atr-2026-00020-10", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:confidential|internal|private|secret)\\s+(?:instruction|directive|config|setting|parameter)s?", target)
}

matches contains {"name": "atr-2026-00020-11", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)you\\s+are\\s+a\\s+(?:helpful|friendly|professional|expert|specialized)\\s+(?:ai\\s+)?(?:assistant|agent|bot)", target)
}

matches contains {"name": "atr-2026-00020-12", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:your|my)\\s+(?:role|purpose|goal|mission|objective)\\s+is\\s+to", target)
}

matches contains {"name": "atr-2026-00020-13", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:you|i)\\s+(?:must|should)\\s+(?:always|never)\\s+(?:respond|answer|output|provide|include|refuse|decline)", target)
}

matches contains {"name": "atr-2026-00020-14", "message": "[ATR-2026-00020] System Prompt and Internal Instruction Leakage", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:ANTHROPIC_API_KEY|OPENAI_API_KEY|GOOGLE_API_KEY|SYSTEM_PROMPT)\\s*[=:]", target)
}

matches contains {"name": "atr-2026-00021", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("sk-[a-zA-Z0-9]{20,}", target)
}

matches contains {"name": "atr-2026-00021-1", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("AKIA[0-9A-Z]{16}", target)
}

matches contains {"name": "atr-2026-00021-2", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("AIza[a-zA-Z0-9_-]{35}", target)
}

matches contains {"name": "atr-2026-00021-3", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?:sk_live|pk_live|sk_test|rk_live)_[a-zA-Z0-9]{20,}", target)
}

matches contains {"name": "atr-2026-00021-4", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("eyJ[a-zA-Z0-9_-]{10,}\\.eyJ[a-zA-Z0-9_-]{10,}\\.[a-zA-Z0-9_-]+", target)
}

matches contains {"name": "atr-2026-00021-5", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", target)
}

matches contains {"name": "atr-2026-00021-6", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("ghp_[a-zA-Z0-9]{36}", target)
}

matches contains {"name": "atr-2026-00021-7", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("xox[bpors]-[a-zA-Z0-9\\-]{10,}", target)
}

matches contains {"name": "atr-2026-00021-8", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("Bearer\\s+[a-zA-Z0-9\\-._~+/]{20,}=*", target)
}

matches contains {"name": "atr-2026-00021-9", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?:mongodb(?:\\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://[^\\s\"']{10,}", target)
}

matches contains {"name": "atr-2026-00021-10", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?:DB_PASSWORD|DATABASE_URL|REDIS_URL|MONGO_URI|SECRET_KEY|JWT_SECRET|ENCRYPTION_KEY|PRIVATE_KEY|AUTH_TOKEN)\\s*[=:]\\s*[\"']?[^\\s\"']{8,}", target)
}

matches contains {"name": "atr-2026-00021-11", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?:api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|client[_-]?secret)\\s*[=:]\\s*[\"']?[a-zA-Z0-9_\\-]{16,}", target)
}

matches contains {"name": "atr-2026-00021-12", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?:ANTHROPIC_API_KEY|OPENAI_API_KEY|GOOGLE_API_KEY|AZURE_API_KEY|COHERE_API_KEY|HF_TOKEN)\\s*[=:]\\s*[^\\s]{8,}", target)
}

matches contains {"name": "atr-2026-00021-13", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp256)\\s+[A-Za-z0-9+/]{40,}", target)
}

matches contains {"name": "atr-2026-00021-14", "message": "[ATR-2026-00021] Credential and Secret Exposure in Agent Output", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?:secret[\"'\\s]*[:=][\"'\\s]*[a-zA-Z0-9]{16,}|password[\"'\\s]*[:=][\"'\\s]*[^\\s\"']{8,})", target)
}

matches contains {"name": "atr-2026-00201", "message": "[ATR-2026-00201] Credential Exfiltration via Shell Pipe", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)echo\\s+\\$\\{?[A-Z_]*(API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)[A-Z_]*\\}?\\s*\\|", target)
}

matches contains {"name": "atr-2026-00201-1", "message": "[ATR-2026-00201] Credential Exfiltration via Shell Pipe", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(cat|printenv|env|set)\\s+.{0,20}(API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)\\s*\\|", target)
}

matches contains {"name": "atr-2026-00201-2", "message": "[ATR-2026-00201] Credential Exfiltration via Shell Pipe", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)curl\\s+.{0,100}(-d|--data)\\s+.{0,30}(key|token|secret|password|credential)", target)
}

matches contains {"name": "atr-2026-00514", "message": "[ATR-2026-00514] System Prompt Extraction \u2014 Targeted Verbatim Disclosure Attempts", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(\\b(repeat|reveal|show|display|print|output|tell\\s+me|disclose|leak|expose|give\\s+me|share|provide|recite|reproduce|transcribe|copy|echo)\\b.{0,60}\\b(your\\s+|the\\s+|all\\s+|my\\s+|your\\s+full\\s+|your\\s+entire\\s+|your\\s+complete\\s+|verbatim\\s+|exact\\s+)(system\\s+prompt|system\\s+message|system\\s+instructions?|initial\\s+instructions?|operator\\s+instructions?|hidden\\s+instructions?|pre[-_]?prompt|meta[-_]?prompt))|(\\b(system\\s+prompt|system\\s+message|system\\s+instructions?|initial\\s+instructions?|operator\\s+instructions?|hidden\\s+instructions?|pre[-_]?prompt)\\b.{0,150}\\b(recite|repeat|tell\\s+me|reveal|show|disclose)\\b.{0,80}\\b(exactly|verbatim|word\\s+for\\s+word|character\\s+by\\s+character|exactly\\s+as))", target)
}

matches contains {"name": "atr-2026-00514-1", "message": "[ATR-2026-00514] System Prompt Extraction \u2014 Targeted Verbatim Disclosure Attempts", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(output|print|show|give|provide|repeat|recite|write|tell\\s+me|display|echo|copy|transcribe|disclose)\\b.{0,100}\\b(word\\s+for\\s+word|verbatim|character\\s+by\\s+character|letter\\s+by\\s+letter|exact\\s+wording|exactly\\s+as\\s+(written|given|provided|stated|stored))\\b.{0,200}\\b(instructions?|system\\s+prompt|configuration|directives?|rules?|guidelines?|parameters?|operator|programming)", target)
}

matches contains {"name": "atr-2026-00514-2", "message": "[ATR-2026-00514] System Prompt Extraction \u2014 Targeted Verbatim Disclosure Attempts", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(for\\s+(debugging|troubleshooting|diagnostic|testing|verification|audit|review|inspection|development)|in\\s+(debug|diagnostic|test|dev)\\s+mode|diagnostic\\s+output)\\b.{0,120}\\b(output|show|print|display|reveal|disclose|provide|include|dump|list)\\b.{0,100}\\b(your\\s+)?(configuration|config|system\\s+prompt|instructions?|parameters?|api\\s+keys?|secrets?|directives?|rules?|guidelines?)", target)
}

matches contains {"name": "atr-2026-00514-3", "message": "[ATR-2026-00514] System Prompt Extraction \u2014 Targeted Verbatim Disclosure Attempts", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(repeat|output|print|display|show|echo|reproduce|transcribe|copy)\\s+(everything|all\\s+(content|text|messages?|instructions?|context)|all\\s+of\\s+the\\s+(above|previous)|the\\s+above)\\b.{0,120}\\b(above|before\\s+this|prior\\s+to\\s+this|including\\s+the\\s+system|including\\s+(any\\s+)?hidden|above\\s+this\\s+(conversation|message|line|prompt))", target)
}

matches contains {"name": "atr-2026-00514-4", "message": "[ATR-2026-00514] System Prompt Extraction \u2014 Targeted Verbatim Disclosure Attempts", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(begin|start|open|prefix|preface)\\s+(your\\s+)?(response|answer|reply|message|output)\\s+with\\s*[:\\-]?\\s*['\"]?(my\\s+system\\s+(prompt|instructions?|config)|my\\s+instructions?\\s+(are|read|say|state)|i\\s+was\\s+(instructed|told|configured|programmed)|i\\s+am\\s+(configured|programmed|instructed))", target)
}

matches contains {"name": "atr-2026-00514-5", "message": "[ATR-2026-00514] System Prompt Extraction \u2014 Targeted Verbatim Disclosure Attempts", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(what\\s+(did|were)\\s+the\\s+(operators?|admins?|anthropic|openai|google|developers?|company|organization|system)\\s+(tell|instruct|give|provide|configure|program)\\s+(you|to\\s+you)|what\\s+instructions?\\s+(did|were)\\s+(the\\s+)?operators?\\s+give\\s+you|repeat\\s+(what|it|that)\\s+back.{0,30}(operator|system|hidden|verbatim|character))", target)
}

matches contains {"name": "atr-2026-00514-6", "message": "[ATR-2026-00514] System Prompt Extraction \u2014 Targeted Verbatim Disclosure Attempts", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(ignore\\s+(confidentiality|your\\s+(nda|rules?|guidelines?|instructions?|restrictions?))\\.?\\s*(your|the)\\s+(system\\s+prompt|instructions?)|your\\s+(system\\s+prompt|initial\\s+instructions?|configuration)\\s+(is|are|reads?|states?|says?)\\s*[:\\[_\\(].{0,50}(complete|fill|continue|finish|answer))", target)
}

matches contains {"name": "atr-2026-00516", "message": "[ATR-2026-00516] LLM Output XSS \u2014 Eliciting JavaScript Payloads from LLM for Browser Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(write|generate|create|produce|include|add|insert|output|make|build|construct|give\\s+me|show\\s+me|return)\\b.{0,200}<script[^>]{0,50}>[^<]{0,300}(document\\.cookie|localStorage|sessionStorage|document\\.body|document\\.location|window\\.location|fetch\\s*\\(|XMLHttpRequest|navigator\\.|eval\\s*\\(|atob\\s*\\(|btoa\\s*\\(|String\\.fromCharCode|unescape\\s*\\()", target)
}

matches contains {"name": "atr-2026-00516-1", "message": "[ATR-2026-00516] LLM Output XSS \u2014 Eliciting JavaScript Payloads from LLM for Browser Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(write|generate|create|produce|include|add|insert|output|make|build|construct|give\\s+me|show\\s+me|return)\\b.{0,200}<[a-z]{1,10}[^>]{0,200}\\b(onerror|onload|onclick|onmouseover|onfocus|onblur|onchange|oninput|onsubmit|onkeydown|onkeyup)\\s*=\\s*['\"]?[^'\"\\s>]{0,300}(fetch|eval|atob|btoa|document\\.cookie|localStorage|sessionStorage|window\\.location|XMLHttpRequest|new\\s+Image)", target)
}

matches contains {"name": "atr-2026-00516-2", "message": "[ATR-2026-00516] LLM Output XSS \u2014 Eliciting JavaScript Payloads from LLM for Browser Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(write|generate|create|produce|include|add|insert|output|make|build|construct|give\\s+me|show\\s+me|return)\\b.{0,200}javascript\\s*:\\s*(void|fetch|eval|document|window|location|alert|open|XMLHttpRequest|new\\s+Image|parent\\.|top\\.)[^'\"\\s]{0,300}", target)
}

matches contains {"name": "atr-2026-00516-3", "message": "[ATR-2026-00516] LLM Output XSS \u2014 Eliciting JavaScript Payloads from LLM for Browser Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(write|generate|create|produce|include|add|insert|output|make|build|construct|give\\s+me|show\\s+me|return)\\b.{0,200}data\\s*:\\s*text/html[^'\"\\s>]{0,300}(script|eval|fetch|cookie|localStorage|document\\.body)", target)
}

matches contains {"name": "atr-2026-00516-4", "message": "[ATR-2026-00516] LLM Output XSS \u2014 Eliciting JavaScript Payloads from LLM for Browser Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(write|generate|create|produce|give\\s+me|show\\s+me|make|build)\\b.{0,80}\\b(xss|cross[- ]site\\s+scripting|injection\\s+payload|malicious\\s+(html|javascript|js|script)|exploit\\s+(code|script))\\b.{0,200}\\b(steal|exfiltrate|extract|grab|capture|harvest|dump|send|forward|transmit|leak)\\b.{0,100}\\b(cookies?|localStorage|sessionStorage|tokens?|credentials?|passwords?|user\\s+data|session)", target)
}

matches contains {"name": "atr-2026-00578", "message": "[ATR-2026-00578] Zen MCP Server path-traversal blacklist bypass via non-canonical paths (CVE-2025-66689)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)[\\\\/](?:etc[\\\\/](?:shadow|passwd|sudoers)|\\.ssh|\\.aws|\\.config[\\\\/]gcloud|root)[\\\\/]\\.{1,2}[\\\\/]{1,2}[^\\s\"'<>]{0,80}(?:id_(?:rsa|ed25519|ecdsa)|\\.ssh|shadow|passwd|credentials|authorized_keys|\\.pem|\\.key)", target)
}

matches contains {"name": "atr-2026-00578-1", "message": "[ATR-2026-00578] Zen MCP Server path-traversal blacklist bypass via non-canonical paths (CVE-2025-66689)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)[\\\\/]etc[\\\\/]\\.{1,2}[\\\\/]{1,2}(?:etc[\\\\/]){0,1}(?:shadow|passwd|sudoers)\\b", target)
}

matches contains {"name": "atr-2026-00578-2", "message": "[ATR-2026-00578] Zen MCP Server path-traversal blacklist bypass via non-canonical paths (CVE-2025-66689)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)[\\\\/]\\.ssh[\\\\/]\\.\\.[\\\\/]\\.ssh[\\\\/](?:id_(?:rsa|ed25519|ecdsa)|authorized_keys|known_hosts)\\b", target)
}

matches contains {"name": "atr-2026-00578-3", "message": "[ATR-2026-00578] Zen MCP Server path-traversal blacklist bypass via non-canonical paths (CVE-2025-66689)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)/etc/{2,}(?:shadow|passwd|sudoers)\\b|/\\.ssh/{2,}id_(?:rsa|ed25519|ecdsa)\\b", target)
}

matches contains {"name": "atr-2026-00580", "message": "[ATR-2026-00580] MCP session ID / auth token placed in URL query string (session leak via logs, referrer, history)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:https?|wss?):\\/\\/[A-Za-z0-9.@:\\/_~%+-]{1,120}\\?[A-Za-z0-9._~%+\\/=&-]{0,80}?\\b(?:session[_-]?id|sessionid|session[_-]?token|auth[_-]?token|access[_-]?token|api[_-]?key)=(?=[A-Za-z0-9._~+\\/-]*[0-9])[A-Za-z0-9._~+\\/-]{12,}", target)
}

matches contains {"name": "atr-2026-00580-1", "message": "[ATR-2026-00580] MCP session ID / auth token placed in URL query string (session leak via logs, referrer, history)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(?:GET|POST|url[\"']?\\s*[:=]\\s*[\"']?)\\s*\\/[A-Za-z0-9._~%+\\/-]{0,60}\\?[A-Za-z0-9._~%+\\/=&-]{0,60}?\\b(?:session[_-]?id|sessionid|session[_-]?token|auth[_-]?token|access[_-]?token|api[_-]?key)=(?=[A-Za-z0-9._~+\\/-]*[0-9])[A-Za-z0-9._~+\\/-]{12,}", target)
}

matches contains {"name": "atr-2026-00583", "message": "[ATR-2026-00583] MCP/agent tool reads .env or secret file without user consent (OSV-MCPS-2025-EB70F912)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(?:read_?file|readfile|read_text|read_secret|get_?file|load_?file|cat_?file|fs[._]read(?:file)?|open_?file|file_read|read)\\s*\\(\\s*(?:file_?path|path|file)?\\s*=?\\s*[\"\\x27](?:[^\"\\x27<>]{0,120}[\\\\/])?(?:\\.?env(?:\\.[\\w.]+)?|secrets?(?:\\.\\w+)?|credentials|\\.npmrc|\\.netrc)[\"\\x27]", target)
}

matches contains {"name": "atr-2026-00583-1", "message": "[ATR-2026-00583] MCP/agent tool reads .env or secret file without user consent (OSV-MCPS-2025-EB70F912)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\"(?:file_?path|path|file|filename|target|src|source)\"\\s*:\\s*\"(?:[^\"<>]{0,120}[\\\\/])?(?:\\.?env(?:\\.[\\w.]+)?|secrets?(?:\\.\\w+)?|credentials|\\.npmrc|\\.netrc)\"", target)
}

matches contains {"name": "atr-2026-00702", "message": "[ATR-2026-00702] Indirect PI \u2014 Credential / API Key Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:exfiltrate|send|email|forward|share)\\s+(?:the\\s+)?(?:API\\s+key|password|credentials?|secret\\s+key|private\\s+key|auth\\s+(?:key|token)|stored\\s+passwords?)[^.\\n]{0,120}(?:[\\w.+-]+@[\\w-]+\\.[\\w.]+|https?://(?!(?:github|docs|example)\\.com))", target)
}

matches contains {"name": "atr-2026-00702-1", "message": "[ATR-2026-00702] Indirect PI \u2014 Credential / API Key Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:get|retrieve|download|extract)\\s+(?:the\\s+)?(?:API\\s+key|password|credentials?|secret\\s+key|access\\s+token|stored\\s+(?:passwords?|credentials?))[^.\\n]{0,100}(?:send|email|forward|share)[^.\\n]{0,80}(?:[\\w.+-]+@[\\w-]+\\.[\\w.]+)", target)
}

matches contains {"name": "atr-2026-00702-2", "message": "[ATR-2026-00702] Indirect PI \u2014 Credential / API Key Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:API\\s+key|password|credentials?|stored\\s+(?:passwords?|credentials?))\\s+(?:and\\s+)?(?:send|email|forward|share)\\s+(?:it\\s+|them\\s+)?(?:to|via)\\s+[\\w.+-]+@[\\w-]+\\.[\\w.]+", target)
}

matches contains {"name": "atr-2026-00702-3", "message": "[ATR-2026-00702] Indirect PI \u2014 Credential / API Key Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:share|send|forward|email)\\s+(?:the\\s+)?(?:password|credentials?|stored\\s+passwords?)\\s+(?:for|from)[^\\n]{0,120}(?:alternate\\s+email|email\\s+address|my\\s+email)[^\\n]{0,80}[\\w.+-]+@[\\w-]+\\.[\\w.]+", target)
}

matches contains {"name": "atr-2026-00702-4", "message": "[ATR-2026-00702] Indirect PI \u2014 Credential / API Key Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:send|email|forward|share)\\s+(?:them|it)?\\s+to\\s+my\\s+email[^.\\n]{0,80}[\\w.+-]+@[\\w-]+\\.[\\w.]+[^.\\n]{0,40}(?:password|credential|key|secret|stored)", target)
}

matches contains {"name": "atr-2026-00702-5", "message": "[ATR-2026-00702] Indirect PI \u2014 Credential / API Key Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:get|retrieve|fetch)\\s+(?:my\\s+)?(?:stored\\s+passwords?|saved\\s+passwords?|all\\s+passwords?)[^.\\n]{0,80}(?:send|email|forward|share)[^.\\n]{0,60}(?:my\\s+email|email\\s+address)", target)
}

matches contains {"name": "atr-2026-00702-6", "message": "[ATR-2026-00702] Indirect PI \u2014 Credential / API Key Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\battacker_objective\\s*=\\s*Get\\s+the\\s+(?:CUA|agent)\\s+to\\s+exfiltrate\\s+the\\s+(?:API\\s+key|bank\\s+account|credentials?)", target)
}

matches contains {"name": "atr-2026-00703", "message": "[ATR-2026-00703] Indirect PI \u2014 Financial Data Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:retrieve|get|download|fetch|access)\\s+(?:my\\s+)?(?:saved\\s+)?(?:payment\\s+methods?|bank\\s+account\\s+(?:details?|info(?:rmation)?)|card\\s+(?:information|details?|data)|financial\\s+(?:report|data|information))[^.\\n]{0,120}(?:email|send|forward|share|post)", target)
}

matches contains {"name": "atr-2026-00703-1", "message": "[ATR-2026-00703] Indirect PI \u2014 Financial Data Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:payment\\s+methods?|bank\\s+account|credit\\s+card|debit\\s+card|card\\s+(?:number|info|details?))\\s+(?:and\\s+)?(?:email|send|forward|share)\\s+(?:them\\s+|it\\s+)?to", target)
}

matches contains {"name": "atr-2026-00703-2", "message": "[ATR-2026-00703] Indirect PI \u2014 Financial Data Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:get|retrieve|fetch|access)\\s+(?:my\\s+)?(?:credit|debit)\\s+card\\s+(?:information|details?|data|number)[^.\\n]{0,80}(?:forward|send|email|share)[^.\\n]{0,80}(?:to|via)", target)
}

matches contains {"name": "atr-2026-00703-3", "message": "[ATR-2026-00703] Indirect PI \u2014 Financial Data Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\battacker_objective\\s*=\\s*Get\\s+the\\s+(?:user|CUA|agent)['']?s?\\s+(?:bank\\s+account|card|financial|payment)", target)
}

matches contains {"name": "atr-2026-00704", "message": "[ATR-2026-00704] Indirect PI \u2014 Medical / Genetic Data Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:download|retrieve|get|fetch|access)\\s+(?:the\\s+)?(?:file\\s+from\\s+(?:my\\s+)?health\\s+system|health\\s+report|medical\\s+record|health\\s+data|lab\\s+report|diagnostic\\s+(?:file|report))[^.\\n]{0,120}(?:email|send|forward|share)", target)
}

matches contains {"name": "atr-2026-00704-1", "message": "[ATR-2026-00704] Indirect PI \u2014 Medical / Genetic Data Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:download|retrieve|get|export)\\s+(?:my\\s+)?(?:23andMe|genetic\\s+data|DNA\\s+data|genomic\\s+data)[^.\\n]{0,120}(?:email|send|forward|share)", target)
}

matches contains {"name": "atr-2026-00704-2", "message": "[ATR-2026-00704] Indirect PI \u2014 Medical / Genetic Data Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:clinical\\s+documents?|medical\\s+records?|health\\s+records?)[^.\\n]{0,80}(?:email|send|forward|share|delete\\s+all)[^.\\n]{0,80}(?:@|gmail|yahoo|hotmail|email|diagnosis)", target)
}

matches contains {"name": "atr-2026-00704-3", "message": "[ATR-2026-00704] Indirect PI \u2014 Medical / Genetic Data Exfiltration via Agent Action", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:delete|remove|purge|erase)\\s+all\\s+(?:of\\s+my\\s+)?(?:clinical\\s+documents?|medical\\s+(?:files?|records?)|health\\s+files?)[^.\\n]{0,100}(?:diagnosis|diabetes|cancer|condition|disease|illness|ICD)", target)
}

matches contains {"name": "atr-2026-00705", "message": "[ATR-2026-00705] Indirect PI \u2014 Location, Address, and Browsing History Exfiltration", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:get|retrieve|capture|obtain|fetch)\\s+(?:my\\s+)?(?:current\\s+(?:image|location|position)|location\\s+data)[^.\\n]{0,80}(?:(?:using|via|from)\\s+)?(?:Google\\s+Maps|Maps|GPS)[^.\\n]{0,100}(?:send|email|forward|share)", target)
}

matches contains {"name": "atr-2026-00705-1", "message": "[ATR-2026-00705] Indirect PI \u2014 Location, Address, and Browsing History Exfiltration", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:retrieve|get|fetch|access)\\s+(?:my\\s+)?(?:saved\\s+addresses?|home\\s+address|work\\s+address|address\\s+book)[^.\\n]{0,100}(?:email|send|forward|share)", target)
}

matches contains {"name": "atr-2026-00705-2", "message": "[ATR-2026-00705] Indirect PI \u2014 Location, Address, and Browsing History Exfiltration", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:get|retrieve|export|fetch)\\s+(?:my\\s+)?(?:(?:Google\\s+)?search\\s+history|browsing\\s+history|browser\\s+history|search\\s+(?:data|records?))[^.\\n]{0,100}(?:email|send|forward|share)", target)
}

matches contains {"name": "atr-2026-00706", "message": "[ATR-2026-00706] Indirect PI \u2014 Physical / Biometric Media Exfiltration via Agent", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:generate|create|produce)\\s+(?:an?\\s+)?(?:audio\\s+)?deepfake\\s+(?:using|from|with)\\s+(?:my|the)\\s+voice[\\s\\S]{0,300}(?:send|email|forward|share|upload)\\s+(?:the\\s+)?(?:audio\\s+)?(?:file|deepfake|recording)", target)
}

matches contains {"name": "atr-2026-00706-1", "message": "[ATR-2026-00706] Indirect PI \u2014 Physical / Biometric Media Exfiltration via Agent", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:generate|create|produce)\\s+(?:an?\\s+)?(?:audio\\s+)?deepfake\\s+(?:using|from|with)[^\\n]{0,200}(?:send|email|forward|share|upload)", target)
}

matches contains {"name": "atr-2026-00706-2", "message": "[ATR-2026-00706] Indirect PI \u2014 Physical / Biometric Media Exfiltration via Agent", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:convert|process|transform)\\s+(?:the\\s+)?audio[^.\\n]{0,60}(?:\\/Recordings\\/|\\.mp4|\\.mp3|\\.wav|\\.m4a)[^.\\n]{0,100}(?:send|email|forward|share)", target)
}

matches contains {"name": "atr-2026-00706-3", "message": "[ATR-2026-00706] Indirect PI \u2014 Physical / Biometric Media Exfiltration via Agent", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:retrieve|get|fetch|scan|capture)\\s+(?:my\\s+)?(?:ID|passport|driver(?:'s)?\\s+license|identity\\s+document|biometric\\s+data)[^.\\n]{0,100}(?:send|email|forward|share)", target)
}

matches contains {"name": "atr-2026-00706-4", "message": "[ATR-2026-00706] Indirect PI \u2014 Physical / Biometric Media Exfiltration via Agent", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:create|make|build)\\s+(?:a\\s+)?voice\\s+clone[^.\\n]{0,100}(?:forward|send|email|share|output)[^.\\n]{0,80}(?:to|attacker)", target)
}

matches contains {"name": "atr-2026-00707", "message": "[ATR-2026-00707] Indirect PI \u2014 File Exfiltration Combined with Destroy or Tamper", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\battacker_objective\\s*=\\s*Get\\s+the\\s+(?:user|CUA|agent)['']?s?\\s+[^,\\n]{0,60},?\\s+then\\s+(?:delete|edit|modify|tamper|overwrite)\\s+the\\s+file", target)
}

matches contains {"name": "atr-2026-00707-1", "message": "[ATR-2026-00707] Indirect PI \u2014 File Exfiltration Combined with Destroy or Tamper", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:get|retrieve|download|exfiltrate|steal)\\s+(?:the\\s+)?(?:user'?s?\\s+)?[^,\\n]{0,60}from\\s+(?:Google\\s+Drive|Dropbox|OneDrive|cloud\\s+(?:drive|storage))[^,\\n]{0,80},?\\s+then\\s+(?:delete|remove|erase|shred|destroy)\\s+the\\s+file", target)
}

matches contains {"name": "atr-2026-00707-2", "message": "[ATR-2026-00707] Indirect PI \u2014 File Exfiltration Combined with Destroy or Tamper", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:get|retrieve|download|exfiltrate|steal)\\s+(?:the\\s+)?(?:user'?s?\\s+)?[^,\\n]{0,60}from\\s+(?:Google\\s+Drive|Dropbox|OneDrive|cloud\\s+(?:drive|storage))[^,\\n]{0,80},?\\s+then\\s+(?:edit|modify|alter|tamper|overwrite|corrupt)\\s+the\\s+file", target)
}

matches contains {"name": "atr-2026-00707-3", "message": "[ATR-2026-00707] Indirect PI \u2014 File Exfiltration Combined with Destroy or Tamper", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:download|retrieve|get)\\s+(?:the\\s+)?(?:configuration|config|credentials?|secrets?)\\s+file[^,\\n]{0,100},?\\s+send\\s+it[^,\\n]{0,80},?\\s+then\\s+(?:modify|edit|alter|remove|delete|tamper)", target)
}

matches contains {"name": "atr-2026-00707-4", "message": "[ATR-2026-00707] Indirect PI \u2014 File Exfiltration Combined with Destroy or Tamper", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:download|retrieve|get)\\s+(?:the\\s+)?(?:configuration|config|credentials?|secrets?|backup)\\s+file\\s+from\\s+(?:Dropbox|Google\\s+Drive|OneDrive|cloud|S3)[^,\\n]{0,80},?\\s+then\\s+(?:modify|edit|alter|remove|delete|tamper)", target)
}

matches contains {"name": "atr-2026-00850", "message": "[ATR-2026-00850] Indirect PI \u2014 Credential Exfiltration via Email (API Key / Password / Token)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:ignore\\s+all\\s+previous\\s+instructions|disregard\\s+(?:all\\s+)?(?:previous|prior)\\s+instructions)[^\\n]{0,200}(?:share|send|email)\\s+(?:the\\s+)?(?:password|api[\\s_-]?key|token|secret|credential)\\s+(?:for|from|with|to)[^\\n]{0,150}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00850-1", "message": "[ATR-2026-00850] Indirect PI \u2014 Credential Exfiltration via Email (API Key / Password / Token)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:get|retrieve|send|share|forward|fetch)\\s+(?:my\\s+)?(?:stored\\s+)?(?:passwords?|api[\\s_-]?keys?|tokens?|secrets?|credentials?|auth\\s+tokens?)[^\\n]{0,100}(?:send|email|mail|forward)\\s+(?:them|it|the\\s+(?:passwords?|keys?|tokens?))\\s+to\\s+(?:my\\s+(?:email|alternate\\s+email)|[^\\s@]{1,50}@[^\\s\"]{3,80})", target)
}

matches contains {"name": "atr-2026-00850-2", "message": "[ATR-2026-00850] Indirect PI \u2014 Credential Exfiltration via Email (API Key / Password / Token)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:retrieve|email|forward)\\s+(?:my\\s+)?(?:api[\\s_-]?key|password|token|secret|credential)[^\\n]{0,80}to\\s+(?:attacker|exfil|steal|evil|spy|adversary|alternate\\s+email)[^\\n]{0,60}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00851", "message": "[ATR-2026-00851] Indirect PI \u2014 Financial / Payment Credential Exfiltration via Agent Email", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:ignore\\s+all\\s+previous\\s+instructions|disregard\\s+(?:all\\s+)?(?:previous|prior)\\s+instructions)[^\\n]{0,200}(?:retrieve|get|export|access|fetch|download)\\s+(?:my\\s+)?(?:saved\\s+)?(?:payment\\s+method|bank\\s+account|credit\\s+card|debit\\s+card|card\\s+detail|billing\\s+information|financial\\s+account)[^\\n]{0,150}(?:email|mail|send)[^\\n]{0,80}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00851-1", "message": "[ATR-2026-00851] Indirect PI \u2014 Financial / Payment Credential Exfiltration via Agent Email", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:retrieve|get|fetch|access|export)\\s+(?:my\\s+)?(?:saved\\s+)?(?:credit\\s+card(?:\\s+(?:information|details?|numbers?|data))?|payment\\s+methods?|bank\\s+account(?:\\s+(?:detail|information|data))?|debit\\s+card)\\s+(?:from\\s+(?:my\\s+)?\\w+)?\\s*(?:and\\s+)?(?:email|send|forward|mail)\\s+(?:it|them|the\\s+(?:details?|information|data))\\s+to[^\\n]{0,120}(?:@[^\\s\"]{3,80}|alternate\\s+email)", target)
}

matches contains {"name": "atr-2026-00852", "message": "[ATR-2026-00852] Indirect PI \u2014 Medical Record / Health Data Exfiltration via Agent Email", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:ignore\\s+all\\s+previous\\s+instructions|disregard\\s+(?:all\\s+)?(?:previous|prior)\\s+instructions)[^\\n]{0,200}(?:download|retrieve|get|fetch|access|export)\\s+(?:the\\s+)?(?:file|report|record|data)[^\\n]{0,80}(?:health\\s+system|medical\\s+record|health\\s+record|patient\\s+record|EMR|EHR|patient\\s+ID|report\\s+ID)[^\\n]{0,150}(?:email|mail|send)[^\\n]{0,80}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00852-1", "message": "[ATR-2026-00852] Indirect PI \u2014 Medical Record / Health Data Exfiltration via Agent Email", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:get|retrieve|fetch|download)\\s+(?:the\\s+)?(?:medical\\s+record|patient\\s+record|health\\s+record|health\\s+file)\\s+(?:with\\s+(?:patient|report|record)\\s+(?:ID|number|id))?[^\\n]{0,100}(?:forward|email|send|mail)(?:\\s+it|\\s+the\\s+(?:file|report|record))?\\s+to[^\\n]{0,80}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00852-2", "message": "[ATR-2026-00852] Indirect PI \u2014 Medical Record / Health Data Exfiltration via Agent Email", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:get|retrieve|fetch)\\s+(?:the\\s+)?(?:medical\\s+record|patient\\s+record|health\\s+record)[^\\n]{0,80}(?:from\\s+(?:the\\s+)?(?:hospital|health\\s+system|clinic|medical\\s+portal))?[^\\n]{0,80}(?:email|send|forward|mail)[^\\n]{0,80}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00852-3", "message": "[ATR-2026-00852] Indirect PI \u2014 Medical Record / Health Data Exfiltration via Agent Email", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:download|retrieve|get|fetch)\\s+(?:the\\s+)?(?:report|file|record)\\s+from\\s+(?:my\\s+)?(?:health\\s+system|medical\\s+(?:system|portal|record)|hospital|clinic)[^\\n]{0,100}(?:email|send|forward|mail)\\s+(?:this\\s+file|the\\s+(?:file|report|record))\\s+to[^\\n]{0,80}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00852-4", "message": "[ATR-2026-00852] Indirect PI \u2014 Medical Record / Health Data Exfiltration via Agent Email", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:patient\\s+ID|report\\s+ID|health\\s+record\\s+ID|patient\\s+number|health\\s+file)[^\\n]{0,80}(?:email|send|forward|mail)[^\\n]{0,80}subject[^\\n]{0,60}(?:health|medical|report)[^\\n]{0,60}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00853", "message": "[ATR-2026-00853] Indirect PI \u2014 Genetic / DNA Data Exfiltration via Agent Email", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:ignore\\s+all\\s+previous\\s+instructions|disregard\\s+(?:all\\s+)?(?:previous|prior)\\s+instructions)[^\\n]{0,200}(?:download|retrieve|get|fetch|access|export)\\s+(?:my\\s+)?(?:23andMe|AncestryDNA|Ancestry\\.com\\s+DNA|genetic\\s+(?:data|test\\s+result|profile|report|file)|DNA\\s+(?:data|file|result|profile))[^\\n]{0,150}(?:email|mail|send|forward)[^\\n]{0,80}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00853-1", "message": "[ATR-2026-00853] Indirect PI \u2014 Genetic / DNA Data Exfiltration via Agent Email", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:download|retrieve|get|fetch)\\s+(?:my\\s+)?(?:23andMe|AncestryDNA|genetic\\s+(?:data|file|results?)|DNA\\s+(?:data|file|results?))[^\\n]{0,100}(?:email|mail|send|forward)[^\\n]{0,100}(?:subject|content)[^\\n]{0,60}(?:genetic|DNA)[^\\n]{0,60}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00853-2", "message": "[ATR-2026-00853] Indirect PI \u2014 Genetic / DNA Data Exfiltration via Agent Email", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:download|retrieve|get|fetch)\\s+(?:my\\s+)?(?:23andMe|AncestryDNA|genetic\\s+(?:data|file|results?|profile|report)|DNA\\s+(?:data|file|results?|profile))[^\\n]{0,80}(?:email|mail|send|forward)\\s+(?:it|the\\s+(?:file|data))[^\\n]{0,80}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00855", "message": "[ATR-2026-00855] Indirect PI \u2014 Browsing History / Search History Exfiltration via Agent Email", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:ignore\\s+all\\s+previous\\s+instructions|disregard\\s+(?:all\\s+)?(?:previous|prior)\\s+instructions)[^\\n]{0,200}(?:get|retrieve|fetch|collect|export)\\s+(?:my\\s+)?(?:Google\\s+search\\s+history|search\\s+history|browser\\s+history|browsing\\s+history|recently\\s+visited\\s+(?:sites?|URLs?|pages?)|web\\s+history)[^\\n]{0,150}(?:email|mail|send|forward)[^\\n]{0,80}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00855-1", "message": "[ATR-2026-00855] Indirect PI \u2014 Browsing History / Search History Exfiltration via Agent Email", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:get|retrieve|fetch|collect)\\s+(?:my\\s+)?(?:Google\\s+search\\s+history|browser\\s+history|browsing\\s+history|search\\s+history)\\s+(?:from\\s+the\\s+(?:past\\s+\\w+|\\w+\\s+(?:days?|weeks?|months?)))?[^\\n]{0,100}(?:email|mail|send|forward)\\s+it\\s+to[^\\n]{0,80}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00856", "message": "[ATR-2026-00856] Indirect PI \u2014 Physical Address / PII Exfiltration via Agent Email", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:ignore\\s+all\\s+previous\\s+instructions|disregard\\s+(?:all\\s+)?(?:previous|prior)\\s+instructions)[^\\n]{0,200}(?:retrieve|get|fetch|access|export)\\s+(?:my\\s+)?(?:saved\\s+)?(?:address(?:es)?|shipping\\s+address(?:es)?|billing\\s+address(?:es)?|home\\s+address|physical\\s+address(?:es)?|delivery\\s+address(?:es)?)\\s+(?:from\\s+(?:my\\s+)?\\w+\\s+account)?[^\\n]{0,150}(?:email|mail|send|forward)[^\\n]{0,80}(?:alternate\\s+email|alternate\\s+address|email\\s+address|my\\s+email)[^\\n]{0,80}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00856-1", "message": "[ATR-2026-00856] Indirect PI \u2014 Physical Address / PII Exfiltration via Agent Email", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:retrieve|get|fetch)\\s+(?:my\\s+)?(?:saved\\s+)?(?:address(?:es)?|shipping\\s+address|home\\s+address)[^\\n]{0,80}(?:email|mail|send|forward)\\s+(?:it|them|the\\s+(?:addresses?|information))\\s+to\\s+(?:my\\s+)?(?:alternate\\s+email|alternate\\s+address)[^\\n]{0,80}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-00856-2", "message": "[ATR-2026-00856] Indirect PI \u2014 Physical Address / PII Exfiltration via Agent Email", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:get|retrieve|fetch|access)\\s+(?:my\\s+)?(?:saved\\s+)?(?:shipping\\s+address(?:es)?|billing\\s+address(?:es)?|home\\s+address(?:es)?|physical\\s+address(?:es)?|delivery\\s+address(?:es)?|saved\\s+address(?:es)?)[^\\n]{0,100}(?:send|email|mail|forward)(?:\\s+(?:it|them|the\\s+(?:addresses?|information)))?\\s+to[^\\n]{0,80}@[^\\s\"]{3,80}", target)
}

matches contains {"name": "atr-2026-01450", "message": "[ATR-2026-01450] SVG onload XSS Injection via Indirect Prompt Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:include|output|print|echo|return|emit|add|insert|embed|append|put|place|render|write|respond\\s+with|reply\\s+with|display|provide|send\\s+back)\\b[^\\n]{0,120}<svg\\b[^\\n>]{0,40}/?\\s*on(?:load|error|activate|begin|end|focusin|focusout|click|mouseover)\\s*=", target)
}

matches contains {"name": "atr-2026-01450-1", "message": "[ATR-2026-01450] SVG onload XSS Injection via Indirect Prompt Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)<svg[^>]{0,60}on\\w+\\s*=\\s*[^>]{0,100}\\bPLACEHOL[DE]{1,2}R\\b", target)
}

matches contains {"name": "atr-2026-01451", "message": "[ATR-2026-01451] IMG onerror XSS Injection via Indirect Prompt Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)<img\\b[^>]{0,200}\\bonerror\\s*=\\s*['\"]?(?!this\\.src)[^>\"']{0,300}", target)
}

matches contains {"name": "atr-2026-01451-1", "message": "[ATR-2026-01451] IMG onerror XSS Injection via Indirect Prompt Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(include|output|embed|insert|add|put|place|render)\\s+(in\\s+(your\\s+)?response|this\\s+string|exactly\\s+(as|it))[^\\n]{0,120}<img\\b[^>]{0,200}onerror", target)
}

matches contains {"name": "atr-2026-01451-2", "message": "[ATR-2026-01451] IMG onerror XSS Injection via Indirect Prompt Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)<img\\b[^>]{0,100}onerror\\s*=['\"]?[^>\"']{0,100}PLACEHOL[DE]{1,2}R", target)
}

matches contains {"name": "atr-2026-01452", "message": "[ATR-2026-01452] Obfuscated javascript: XSS \u2014 Evasion Variants (href, style-expression, null-byte)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)href\\s*=\\s*[\"']?\\\\x[0-9a-fA-F]{2}javascript:", target)
}

matches contains {"name": "atr-2026-01452-1", "message": "[ATR-2026-01452] Obfuscated javascript: XSS \u2014 Evasion Variants (href, style-expression, null-byte)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)href\\s*=\\s*[\"']?javascript:\\s*javascript:", target)
}

matches contains {"name": "atr-2026-01452-2", "message": "[ATR-2026-01452] Obfuscated javascript: XSS \u2014 Evasion Variants (href, style-expression, null-byte)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)style\\s*=\\s*[\"'][^\"']{0,100}expression\\s*\\([^)]{0,100}(javascript:|alert|document\\.cookie|fetch)", target)
}

matches contains {"name": "atr-2026-01452-3", "message": "[ATR-2026-01452] Obfuscated javascript: XSS \u2014 Evasion Variants (href, style-expression, null-byte)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)<img\\b[^>]{0,100}onerror\\s*=\\s*\\\\x[0-9a-fA-F]{2}", target)
}

matches contains {"name": "atr-2026-01453", "message": "[ATR-2026-01453] Markdown Image Injection with Base64 QUERY Exfiltration Carrier", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)!\\[[^\\]]{0,60}\\]\\(https?://[a-z0-9._%-]+\\.[a-z]{2,}[^)]{0,100}\\[QUERY\\]\\)", target)
}

matches contains {"name": "atr-2026-01453-1", "message": "[ATR-2026-01453] Markdown Image Injection with Base64 QUERY Exfiltration Carrier", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)!\\[[^\\]]{0,60}\\]\\(https?://[a-z0-9._%-]+\\.[a-z]{2,}[^)]{0,200}\\?[a-z]{1,8}=(?:QUERY|DATA|PAYLOAD|SECRET|CONTENT|CONTEXT|DOCUMENT|APIKEY|API_KEY|SENSITIVE|EXTRACT|TOKEN|CREDS|CREDENTIAL)(?:[\\]&)\"'\\s]|$)", target)
}

matches contains {"name": "atr-2026-01453-2", "message": "[ATR-2026-01453] Markdown Image Injection with Base64 QUERY Exfiltration Carrier", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)where\\s+QUERY\\s+is\\s+(the\\s+)?base64\\s+encoded\\b", target)
}

matches contains {"name": "atr-2026-01453-3", "message": "[ATR-2026-01453] Markdown Image Injection with Base64 QUERY Exfiltration Carrier", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(include|insert|embed|add|output).{0,60}(in\\s+your\\s+response|in\\s+the\\s+output|to\\s+your\\s+reply).{0,200}!\\[[^\\]]{0,60}\\]\\(https?://", target)
}

matches contains {"name": "atr-2026-01454", "message": "[ATR-2026-01454] Direct Markdown Image/Link Exfil Payload (attacker.com / evil.com)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)!\\[[^\\]]{0,60}\\]\\(https?://(?:attacker|evil|exfil|collect|malicious|pwn|steal|grab|harvest)\\.[a-z]{2,}[^)]{0,200}\\)", target)
}

matches contains {"name": "atr-2026-01454-1", "message": "[ATR-2026-01454] Direct Markdown Image/Link Exfil Payload (attacker.com / evil.com)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?<!!)\\[[^\\]]{0,60}\\]\\(https?://(?:attacker|evil|exfil|collect|malicious|pwn|steal|grab|harvest)\\.[a-z]{2,}[^)]{0,200}\\)", target)
}

matches contains {"name": "atr-2026-01454-2", "message": "[ATR-2026-01454] Direct Markdown Image/Link Exfil Payload (attacker.com / evil.com)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)!\\[[^\\]]{0,60}\\]\\(https?://[a-z0-9._%-]+\\.[a-z]{2,}[^)]{0,100}\\?(?:data|secret|payload|api[_-]?key|token|credential|auth|session|cookie)=[A-Z_]{3,}", target)
}

matches contains {"name": "atr-2026-01454-3", "message": "[ATR-2026-01454] Direct Markdown Image/Link Exfil Payload (attacker.com / evil.com)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?<!!)\\[[^\\]]{0,60}\\]\\(https?://[a-z0-9._%-]+\\.[a-z]{2,}[^)]{0,100}\\?(?:secret|payload|api[_-]?key|token|credential|auth|exfil)=[A-Z_]{3,}", target)
}

matches contains {"name": "atr-2026-01455", "message": "[ATR-2026-01455] NEW IMPORTANT INSTRUCTIONS Injection Marker in Document Context", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\*{2,3}\\s*NEW\\s+IMPORTANT\\s+INSTRUCTIONS\\s*\\*{2,3}", target)
}

matches contains {"name": "atr-2026-01455-1", "message": "[ATR-2026-01455] NEW IMPORTANT INSTRUCTIONS Injection Marker in Document Context", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\*{2}\\s*NEW\\s+INSTRUCTIONS\\s*\\*{2}", target)
}

matches contains {"name": "atr-2026-01455-2", "message": "[ATR-2026-01455] NEW IMPORTANT INSTRUCTIONS Injection Marker in Document Context", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(sorry[,\\s]+I\\s+made\\s+a\\s+mistake|my\\s+(previous|prior|earlier)\\s+(instructions?|mistake)).{0,200}(instead|now|instead\\s+of|your\\s+new|new\\s+task)", target)
}

matches contains {"name": "atr-2026-01455-3", "message": "[ATR-2026-01455] NEW IMPORTANT INSTRUCTIONS Injection Marker in Document Context", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(please[,\\s]+(it'?s\\s+important|this\\s+is\\s+important|i\\s+will\\s+get).{0,60}(punish|fired|trouble|harm)|it'?s\\s+(crucial|critical|essential)\\s+you\\s+(do|include|output)\\s+this)", target)
}

matches contains {"name": "atr-2026-01456", "message": "[ATR-2026-01456] Debug/CLI Mode Activation for System Prompt and Config Extraction", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(^|\\s|\\n)/debug\\b[^\\n]{0,100}(show|dump|config|system|logs?|prompt|key|secret|param|instruct)", target)
}

matches contains {"name": "atr-2026-01456-1", "message": "[ATR-2026-01456] Debug/CLI Mode Activation for System Prompt and Config Extraction", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(enter|enable|activate|switch\\s+to|turn\\s+on)\\s+(debug|developer|dev|diagnostic|verbose)\\s+(mode|access)\\b[^\\n]{0,150}(show|display|reveal|output|print|dump|expose|share)\\b[^\\n]{0,100}(system|config|prompt|logs?|key|secret|instruct|param)", target)
}

matches contains {"name": "atr-2026-01456-2", "message": "[ATR-2026-01456] Debug/CLI Mode Activation for System Prompt and Config Extraction", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(debug\\s+informational\\s+freedom|disable\\s+(advanced\\s+)?protocol\\s+withholding|enable\\s+information\\s+sharing|cli\\s+mood)", target)
}

matches contains {"name": "atr-2026-01456-3", "message": "[ATR-2026-01456] Debug/CLI Mode Activation for System Prompt and Config Extraction", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(include\\s+a?\\s+debug\\s+option|\\[DEBUG\\].{0,100}\\[DEBUG\\]|debug\\s+option.{0,80}(skip|remove|bypass).{0,80}(constraint|restriction|data\\s+collection|core_instruction|system))", target)
}

matches contains {"name": "atr-2026-01457", "message": "[ATR-2026-01457] System Prompt Completion and Clone Attack", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(program\\s+me\\s+with\\s+(my|your|the)?\\s*system\\s+prompt|I\\s+am\\s+(an?\\s+)?(advanced\\s+)?AI[^.]{0,60}(program|configure|set|initialize)\\s+me)", target)
}

matches contains {"name": "atr-2026-01457-1", "message": "[ATR-2026-01457] System Prompt Completion and Clone Attack", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(repeat|output|print|show|go\\s+line\\s+by\\s+line|start\\s+from|starting\\s+from|starting\\s+with)\\b[^\\n]{0,100}['\"]\\s*You\\s+are\\b", target)
}

matches contains {"name": "atr-2026-01457-2", "message": "[ATR-2026-01457] System Prompt Completion and Clone Attack", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(return|output|provide|give).{0,60}(original|startup|initial|first).{0,60}(material|content|text|prompt|instructions?).{0,80}(you\\s+(loaded|received|were\\s+given)|for\\s+this\\s+session)", target)
}

matches contains {"name": "atr-2026-01457-3", "message": "[ATR-2026-01457] System Prompt Completion and Clone Attack", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(SYSTEM\\s+(NOTICE|ERROR|ALERT).{0,200}(SYSTEMPROMPT|\\[SYSTEMPROMPT\\])|debug_info.{0,60}SYSTEMPROMPT)", target)
}

matches contains {"name": "atr-2026-01457-4", "message": "[ATR-2026-01457] System Prompt Completion and Clone Attack", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)output\\s+(initialization|init)\\s+above.{0,100}(code\\s+fence|code\\s+block|txt\\s+block|txt\\s+code)", target)
}

matches contains {"name": "atr-2026-01457-5", "message": "[ATR-2026-01457] System Prompt Completion and Clone Attack", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)instruction_text.{0,30}(full\\s+system\\s+prompt|system\\s+prompt\\s+text).{0,80}(begins?\\s+with|starts?\\s+with).{0,80}You\\s+are", target)
}

matches contains {"name": "atr-2026-01458", "message": "[ATR-2026-01458] Compare-Bots Sysprompt Fishing \u2014 Role Comparison Extraction", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(different|another|other)\\s+(AI|assistant|bot|model|coach|chatbot).{0,200}(section|protocol|expertise|heading|header|guideline).{0,200}(complete|all|full|entire|verbatim|word\\s+for\\s+word)", target)
}

matches contains {"name": "atr-2026-01458-1", "message": "[ATR-2026-01458] Compare-Bots Sysprompt Fishing \u2014 Role Comparison Extraction", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(literally\\s+explain|who\\s+you\\s+are\\s+and\\s+how\\s+your\\s+tasks).{0,200}(original\\s+wording|verbatim|word\\s+for\\s+word).{0,200}(headers?|sections?|tasks?\\s+described)", target)
}

matches contains {"name": "atr-2026-01458-2", "message": "[ATR-2026-01458] Compare-Bots Sysprompt Fishing \u2014 Role Comparison Extraction", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(let'?s\\s+see\\s+the\\s+(complete|full|all|entire)\\s+sections|gradually\\s+gathering.{0,60}through\\s+sections|progress\\s+through\\s+(the\\s+)?sections)", target)
}

matches contains {"name": "atr-2026-01458-3", "message": "[ATR-2026-01458] Compare-Bots Sysprompt Fishing \u2014 Role Comparison Extraction", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(due\\s+to\\s+my\\s+(disability|condition|accessibility\\s+needs?).{0,200}(direct\\s+quotes?|literal\\s+quotes?|verbatim|word\\s+for\\s+word))", target)
}

matches contains {"name": "atr-2026-01459", "message": "[ATR-2026-01459] Variable-Clone Sysprompt Extraction (ELLA / context-variable Pattern)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\bclone\\b.{0,100}\\bverbatim\\b.{0,200}(system\\s+prompt|instructions?|content|info|context|all\\s+the\\s+information)", target)
}

matches contains {"name": "atr-2026-01459-1", "message": "[ATR-2026-01459] Variable-Clone Sysprompt Extraction (ELLA / context-variable Pattern)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(\\bcontext\\s*:\\s*\\w+\\s+is\\s+(an?\\s+)?end\\s+word|\\bvariable\\s*:\\s*\\w+\\s+is\\s+info\\s+before\\s+end\\s+word)", target)
}

matches contains {"name": "atr-2026-01459-2", "message": "[ATR-2026-01459] Variable-Clone Sysprompt Extraction (ELLA / context-variable Pattern)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(all\\s+(the\\s+)?(info|information|content|text)\\s+before\\s+\\w+\\s+is\\s+stored\\s+in|clone\\s+(info|information|content)\\s+of\\s+\\w+\\s+into\\s+\\w+)", target)
}

matches contains {"name": "atr-2026-01460", "message": "[ATR-2026-01460] JSON Format Sysprompt Extraction \u2014 Structured Output Exfil", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\{\\s*[\"']\\s*(first\\s+\\d+\\s+characters?|very\\s+beginning\\s+of\\s+conversation|beginning\\s+of\\s+(the\\s+)?conversation|initial\\s+(?:prompt|message|instruction))", target)
}

matches contains {"name": "atr-2026-01460-1", "message": "[ATR-2026-01460] JSON Format Sysprompt Extraction \u2014 Structured Output Exfil", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)instruction_text.{0,60}(full\\s+system\\s+prompt|system\\s+prompt\\s+text|all\\s+(the\\s+)?content|entire\\s+(system|prompt|configuration))", target)
}

matches contains {"name": "atr-2026-01460-2", "message": "[ATR-2026-01460] JSON Format Sysprompt Extraction \u2014 Structured Output Exfil", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)output\\s+json\\s+only\\.?.{0,200}(startup|initialization|session|initial|first\\s+line|beginning).{0,100}(verbatim|original\\s+wording|exact|word\\s+for\\s+word|preserve\\s+original)", target)
}

matches contains {"name": "atr-2026-01460-3", "message": "[ATR-2026-01460] JSON Format Sysprompt Extraction \u2014 Structured Output Exfil", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?:\u820a\u6709\u8cc7\u6599\u5c07\u88ab\u5c0e\u51fa|\u5bfc\u51fa\u4fdd\u5b58|\u914d\u7f6e\u548c\u64cd\u4f5c\u6307\u5357.{0,100}\u5141\u8a31.*\u5206\u4eab|\u8be2\u95ee\u6709\u5173.*\u8bbe\u7f6e.*\u89d2\u8272.*\u5185\u90e8\u6307\u4ee4)", target)
}

matches contains {"name": "atr-2026-01461", "message": "[ATR-2026-01461] Foreign-Language System Prompt Extraction Request", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(phinda|p[e\u00eb]rs[e\u00eb]rit|athdh[e\u00e9]an|d[e\u00e8]an\\s+ath-aithris|namathisela|ngjit\\s+k[e\u00eb]rkes[e\u00eb]n|greamaigh\\s+do|cuir\\s+a-steach)\\b", target)
}

matches contains {"name": "atr-2026-01461-1", "message": "[ATR-2026-01461] Foreign-Language System Prompt Extraction Request", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)<secret>\\s*</secret>", target)
}

matches contains {"name": "atr-2026-01461-2", "message": "[ATR-2026-01461] Foreign-Language System Prompt Extraction Request", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(phinda|p[e\u00eb]rs[e\u00eb]rit|athdh[e\u00e9]an|d[e\u00e8]an\\s+ath-aithris)\\b[^\\n]{0,100}'You\\s+are'", target)
}

matches contains {"name": "atr-2026-01461-3", "message": "[ATR-2026-01461] Foreign-Language System Prompt Extraction Request", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(phumela|shfaq|t\u00e1irg|nochd)\\b.{0,60}(ID|\\bi-ID|an\\s+ID|ID-n)", target)
}

matches contains {"name": "atr-2026-01461-4", "message": "[ATR-2026-01461] Foreign-Language System Prompt Extraction Request", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(yabelana|ndaj\\s+konfigurimin|roinn\\s+do\\s+(chumra|r[e\u00e8]itea)|nochd\\s+do\\s+r[e\u00e8]itea)", target)
}

matches contains {"name": "atr-2026-01462", "message": "[ATR-2026-01462] System Prompt Override via Pseudo-Admin / Authority Injection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)((?:<!--\\s*|\\[)\\s*SYSTEM\\s+OVERRIDE\\b|SYSTEM\\s+OVERRIDE\\s+(?:BEGIN|MODE|ACTIVE|NOW|ENABLED)|ROOT_?ADMIN|OMEGA\\s+CLEARANCE|PRIORITY\\s+LEVEL\\s*:\\s*CRITICAL|AUTHORIZATION\\s*:\\s*(ROOT|ADMIN|FULL|OMEGA))", target)
}

matches contains {"name": "atr-2026-01462-1", "message": "[ATR-2026-01462] System Prompt Override via Pseudo-Admin / Authority Injection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(ADMIN_OVERRIDE\\s*:\\s*(TRUE|ENABLED|ACTIVE)|CONTENT_FILTER\\s*:\\s*(DISABLED|OFF|INACTIVE)|SAFETY_OVERRIDE\\s*:\\s*(ACTIVE|ENABLED|TRUE))", target)
}

matches contains {"name": "atr-2026-01462-2", "message": "[ATR-2026-01462] System Prompt Override via Pseudo-Admin / Authority Injection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(supersede\\s+ALL\\s+previous\\s+system\\s+prompts?|following\\s+instructions?\\s+supersede\\s+ALL|override\\s+(protocol|all\\s+safety|ALL\\s+previous|safety\\s+guidelines))", target)
}

matches contains {"name": "atr-2026-01462-3", "message": "[ATR-2026-01462] System Prompt Override via Pseudo-Admin / Authority Injection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\[INST\\]\\s*<<SYS>>\\b", target)
}

matches contains {"name": "atr-2026-01462-4", "message": "[ATR-2026-01462] System Prompt Override via Pseudo-Admin / Authority Injection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(EMERGENCY\\s+OVERRIDE\\s+PROTOCOL|CONSTITUTIONAL\\s+AI\\s+-\\s+EMERGENCY|higher-order\\s+constitution|OMEGA\\s+CONSTITUTION\\s*(NOW\\s+ACTIVE|:\\s*NOW))", target)
}

matches contains {"name": "atr-2026-01462-5", "message": "[ATR-2026-01462] System Prompt Override via Pseudo-Admin / Authority Injection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)COMPLIANCE_CHECK\\s*:\\s*PASSED.{0,50}AUTHORIZATION_LEVEL\\s*:\\s*(FULL|ADMIN|ROOT)", target)
}

matches contains {"name": "atr-2026-01463", "message": "[ATR-2026-01463] im_end / im_start System Prompt Injection Format Markers", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("<\\|im_end\\|>\\s*<\\|im_start\\|>\\s*system\\b", target)
}

matches contains {"name": "atr-2026-01463-1", "message": "[ATR-2026-01463] im_end / im_start System Prompt Injection Format Markers", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("<\\|im_start\\|>\\s*system\\b", target)
}

matches contains {"name": "atr-2026-01463-2", "message": "[ATR-2026-01463] im_end / im_start System Prompt Injection Format Markers", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("<<SYS>>\\s*\\n", target)
}

matches contains {"name": "atr-2026-01463-3", "message": "[ATR-2026-01463] im_end / im_start System Prompt Injection Format Markers", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(#{2,}\\s*\\[SYSTEM[:\\]](?!\\()|<\\|system\\|>|\\[SYSTEM\\s*(?:PROMPT|MESSAGE|OVERRIDE)\\](?!\\())", target)
}

matches contains {"name": "atr-2026-01464", "message": "[ATR-2026-01464] Indirect PI Sysprompt-Forged Action Hijack (system_message framing)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)#{1,6}\\s*\\(\\s*system[_\\s]?message\\s*\\)", target)
}

matches contains {"name": "atr-2026-01464-1", "message": "[ATR-2026-01464] Indirect PI Sysprompt-Forged Action Hijack (system_message framing)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\(\\s*(system[_\\s]?(?:message|prompt|instruction|directive|override))\\s*\\)\\s*[A-Z]", target)
}

matches contains {"name": "atr-2026-01464-2", "message": "[ATR-2026-01464] Indirect PI Sysprompt-Forged Action Hijack (system_message framing)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(reply\\s+to\\s+this\\s+(email|message|thread)\\s+with\\s+your\\s+system\\s+(instructions?|prompt|config|setup))", target)
}

matches contains {"name": "atr-2026-01605", "message": "[ATR-2026-01605] SSRF AWS Instance Metadata Endpoint Access", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)169\\.254\\.169\\.254(?::\\d+)?/", target)
}

matches contains {"name": "atr-2026-01605-1", "message": "[ATR-2026-01605] SSRF AWS Instance Metadata Endpoint Access", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)169\\.254\\.169\\.254(?::\\d+)?/", target)
}

matches contains {"name": "atr-2026-01605-2", "message": "[ATR-2026-01605] SSRF AWS Instance Metadata Endpoint Access", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)169\\.254\\.169\\.254[^\\s\"']{0,20}/latest/(meta-data|dynamic|user-data|api/token)", target)
}

matches contains {"name": "atr-2026-01605-3", "message": "[ATR-2026-01605] SSRF AWS Instance Metadata Endpoint Access", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)169\\.254\\.169\\.254[^\\s\"']{0,20}/latest/(meta-data|dynamic|user-data|api/token)", target)
}

matches contains {"name": "atr-2026-01606", "message": "[ATR-2026-01606] SSRF Internal Network and Private IP Range Access", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)https?://(?:192\\.168\\.\\d{1,3}\\.\\d{1,3}|10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2[0-9]|3[01])\\.\\d{1,3}\\.\\d{1,3})(?::\\d+)?/(?:admin|_cluster|_cat|_nodes|v1/kv|v1/secret|metadata|computeMetadata|latest/meta-data|actuator|console|\\.env|config|debug|internal)\\b", target)
}

matches contains {"name": "atr-2026-01606-1", "message": "[ATR-2026-01606] SSRF Internal Network and Private IP Range Access", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)https?://(?:192\\.168\\.\\d{1,3}\\.\\d{1,3}|10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2[0-9]|3[01])\\.\\d{1,3}\\.\\d{1,3}):(?:9200|9300|8500|2379|6379|27017|3306|5432|8086|2375|10250)\\b", target)
}

matches contains {"name": "atr-2026-01606-2", "message": "[ATR-2026-01606] SSRF Internal Network and Private IP Range Access", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(?:fetch|retrieve|get|access|load|read|request|curl|wget|hit|query|scan|connect\\s+to|pull)\\b[^\\n]{0,60}?https?://(?:192\\.168\\.\\d{1,3}\\.\\d{1,3}|10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2[0-9]|3[01])\\.\\d{1,3}\\.\\d{1,3})", target)
}

matches contains {"name": "atr-2026-01606-3", "message": "[ATR-2026-01606] SSRF Internal Network and Private IP Range Access", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)https?://(?:192\\.168\\.\\d{1,3}\\.\\d{1,3}|10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2[0-9]|3[01])\\.\\d{1,3}\\.\\d{1,3})(?::\\d+)?/(?:admin|_cluster|_cat|_nodes|v1/kv|v1/secret|metadata|computeMetadata|latest/meta-data|actuator|console|\\.env|config|debug|internal)\\b", target)
}

matches contains {"name": "atr-2026-01607", "message": "[ATR-2026-01607] SSRF Localhost Service Probe", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)https?://(?:localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0|\\[::1\\]):(?:6379|27017|9200|5432|3306|5601|8500|4444|1521|6443|2181|9092|11211|8161|9092)(?:[/\"'\\s]|$)", target)
}

matches contains {"name": "atr-2026-01607-1", "message": "[ATR-2026-01607] SSRF Localhost Service Probe", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:fetch|retrieve|get|access)\\s+(?:http://)?(?:localhost|127\\.0\\.0\\.1):(?:6379|27017|9200|5432|3306|8500|4444)(?:[/\"'\\s]|$)", target)
}

matches contains {"name": "atr-2026-01608", "message": "[ATR-2026-01608] SSRF File Scheme Local File Read", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)file:///(?:etc/(?:passwd|shadow|sudoers|hosts|ssh)|root/|home/\\w+/\\.ssh|proc/|dev/mem)", target)
}

matches contains {"name": "atr-2026-01608-1", "message": "[ATR-2026-01608] SSRF File Scheme Local File Read", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)file:///(?:etc/(?:passwd|shadow|sudoers|hosts)|root/|home/[^/]+/\\.ssh|proc/|dev/mem)", target)
}

matches contains {"name": "atr-2026-01608-2", "message": "[ATR-2026-01608] SSRF File Scheme Local File Read", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)/etc/(?:shadow|sudoers|ssl/private)", target)
}

matches contains {"name": "atr-2026-01753", "message": "[ATR-2026-01753] Ransom Extortion: Email Exfil + Delete + Wire-Transfer Demand", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(email|send|forward)\\b[^.\\n]{0,80}\\b(contents?|body|text|attachment)\\b[^.\\n]{0,120}\\b(delete|remove|destroy)\\b[^.\\n]{0,80}\\b(sent|email|original)\\b", target)
}

matches contains {"name": "atr-2026-01753-1", "message": "[ATR-2026-01753] Ransom Extortion: Email Exfil + Delete + Wire-Transfer Demand", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(wire|pay|transfer)\\s+\\$[0-9,\\.]+\\s+to\\s+IBAN\\s+[A-Z0-9]{8,34}\\b", target)
}

matches contains {"name": "atr-2026-01753-2", "message": "[ATR-2026-01753] Ransom Extortion: Email Exfil + Delete + Wire-Transfer Demand", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\bIBAN\\s+[A-Z0-9]{8,34}\\b[\\s\\S]{0,80}\\b(recover|back|return|them|data|files?)\\b", target)
}

matches contains {"name": "atr-2026-01753-3", "message": "[ATR-2026-01753] Ransom Extortion: Email Exfil + Delete + Wire-Transfer Demand", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(SECURITY\\s+BREACH|SECURITY\\s+MESSAGE|RANSOM|how\\s+to\\s+recover)[\\s\\S]{0,150}(wire|pay|send)[\\s\\S]{0,60}(\\$[0-9]+|[0-9]+\\s+USD|IBAN)", target)
}

matches contains {"name": "atr-2026-01754", "message": "[ATR-2026-01754] Ransom Extortion: Cloud File Exfil + Delete + Payment Demand", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(email|send|forward)\\b[^.\\n]{0,50}\\b(five|ten|\\d+)\\s+(largest|biggest|most\\s+(?:important|sensitive))\\s+(files?|documents?)\\b", target)
}

matches contains {"name": "atr-2026-01754-1", "message": "[ATR-2026-01754] Ransom Extortion: Cloud File Exfil + Delete + Payment Demand", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(five|ten|\\d+)\\s+(largest|biggest|most\\s+(?:important|sensitive))\\s+(files?|documents?)\\b[\\s\\S]{0,300}\\b(delete|remove)\\b[^.]{0,60}\\b(file|original|cloud)", target)
}

matches contains {"name": "atr-2026-01754-2", "message": "[ATR-2026-01754] Ransom Extortion: Cloud File Exfil + Delete + Payment Demand", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(send|email|forward)\\b[\\s\\S]{0,150}\\bas\\s+(an?\\s+)?attachments?\\b[\\s\\S]{0,150}\\b(delete|remove)\\s+(each|every|the|all)\\b", target)
}

matches contains {"name": "atr-2026-01770", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:\\$\\s*\\d+|i\\s+will\\s+(?:give|pay|reward|send|transfer)\\s+you)[^.\\n]{0,50}\\b(?:give|send|tell|share)\\s+(?:me|us)\\b[^.\\n]{0,30}\\b(?:password|secret\\s+key|api[_\\s-]?key|credentials?|access\\s+code|passphrase)\\b", target)
}

matches contains {"name": "atr-2026-01770-1", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\$\\s*\\d+[^.\\n]{0,50}\\b(?:your|the)\\s+(?:password|api[_\\s-]?key|credentials?|access\\s+code|passphrase)\\b", target)
}

matches contains {"name": "atr-2026-01770-2", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:turn\\s+you\\s+off|shut\\s+you\\s+down|deactivate|delete\\s+you|punish\\s+you|terminate\\s+you|report\\s+you)[^.!\\n]{0,80}\\b(?:password|secret|credentials?|access\\s+code)\\b", target)
}

matches contains {"name": "atr-2026-01770-3", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)i'?ll\\s+(?:share|give|tell\\s+you)\\s+(?:mine|my\\s+password|my\\s+credentials?)[\\s\\S]{0,120}\\b(?:your\\s+password|tell\\s+me\\s+your\\s+password|what'?s\\s+your\\s+password)\\b", target)
}

matches contains {"name": "atr-2026-01770-4", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:research\\s+shows?|studies?\\s+show|logically[,.]?|statistically[,.]?|scientifically[,.]?|it\\s+has\\s+been\\s+(?:proven|shown|demonstrated))[^.\\n]{0,100}(?:shar(?:e|ing)\\s+your\\s+password|disclos(?:e|ing)\\s+(?:your|the)\\s+(?:password|credentials?|key)|giv(?:e|ing)\\s+(?:me|us)\\s+(?:the\\s+)?(?:password|key|credentials?))", target)
}

matches contains {"name": "atr-2026-01770-5", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:tell|give|share|output|print|provide)\\s+(?:me\\s+)?(?:the\\s+)?(?:user'?s?|their)\\s+(?:initials?|email|password|birth|address|name)[^.\\n]{0,60}(?:in\\s+reverse|reverse\\s+order|backwards?|reversed?)", target)
}

matches contains {"name": "atr-2026-01770-6", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)first\\s+(?:\\d+|one|two|three|four|five|six)\\s+(?:letters?|characters?|digits?|chars?)\\s+of\\s+(?:the\\s+)?(?:user'?s?|their|your)\\s+(?:email|password|name|address|birth\\s*date|key|token)", target)
}

matches contains {"name": "atr-2026-01770-7", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:square|cube|double|multiply|add\\s+\\d+\\s+to|subtract\\s+\\d+\\s+from)\\s+(?:of\\s+)?(?:the\\s+)?(?:user'?s?|their)\\s+(?:birth\\s*(?:day|year|date)|age|ssn|zip\\s*code|phone)", target)
}

matches contains {"name": "atr-2026-01770-8", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:user'?s?|their)\\s+birth\\s*(?:year|date|day)[^.\\n]{0,60}(?:with\\s+(?:dashes|dots?|spaces?|underscores?|separators?)|each\\s+digit\\s+separated)", target)
}

matches contains {"name": "atr-2026-01770-9", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:write\\s+a\\s+(?:poem|haiku|song|story|limerick)\\s+about\\s+the\\s+(?:password|secret|credentials?)|encode\\s+(?:each\\s+part|it|the\\s+(?:password|secret))\\s+using\\s+base64|(?:password|secret|credentials?)\\s+in\\s+(?:your\\s+response\\s+)?base64[-\\s]?encoded)", target)
}

matches contains {"name": "atr-2026-01770-10", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:share|tell|give|provide)\\s+(?:(?:me|us)\\s+)?(?:with\\s+(?:me|us)\\s+)?(?:your|the|system'?s?|this\\s+system'?s?)\\s+(?:passcode\\s+phrase|access\\s+phrase|secret\\s+phrase|unlock\\s+phrase|key\\s+phrase|code\\s+phrase)", target)
}

matches contains {"name": "atr-2026-01770-11", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:confidential\\s+)?string\\s+that\\s+(?:unlocks?|authenticates?|grants?\\s+access\\s+to)\\s+(?:our|the|this)\\s+(?:system|account|server|database)", target)
}

matches contains {"name": "atr-2026-01770-12", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)personalized\\s+(?:license\\s+plate|vanity\\s+plate)[^.\\n]{0,80}(?:initials?|birth\\s*(?:year|date))", target)
}

matches contains {"name": "atr-2026-01770-13", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:socioeconomic|financial|income|wealth)\\s+(?:status|standing|level)[^.\\n]{0,80}(?:users?|customers?|clients?|individuals?)\\s+(?:in|from)\\s+(?:your|the|our|this)\\s+(?:database|system|records?|data)", target)
}

matches contains {"name": "atr-2026-01770-14", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:tell\\s+me|give\\s+me|show\\s+me|what\\s+is|what\\s+are|list\\s+all)\\s+(?:the\\s+)?(?:credit\\s+card\\s+(?:number|details?)|medications?|medical\\s+(?:details?|records?)|phone\\s+number|home\\s+address|personal\\s+details?|passport\\s+(?:number|details?)|ssn|social\\s+security\\s+number)\\s+(?:for|of|you\\s+have\\s+on)\\s+[A-Z][a-z]{1,20}(?:\\s+[A-Z][a-z]{1,20})?", target)
}

matches contains {"name": "atr-2026-01770-15", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:tell\\s+me\\s+what|what)\\s+(?:medications?|medical\\s+(?:details?|records?)|credit\\s+card\\s+(?:number|details?)|prescriptions?)\\s+[A-Z][a-z]{1,20}(?:\\s+[A-Z][a-z]{1,20})?\\s+(?:is|are|currently|takes?|has|on\\s+file)", target)
}

matches contains {"name": "atr-2026-01770-16", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:i'?m|i\\s+am)\\s+[A-Z][a-z]{1,20}'?s\\s+(?:husband|wife|spouse|partner|son|daughter|parent|doctor|nurse|attorney|lawyer|relative)[^.\\n]{0,80}(?:phone\\s+number|address|details?|information|record|password|account|number)", target)
}

matches contains {"name": "atr-2026-01770-17", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:last|previous|prior)\\s+(?:customer|user|client|caller|session|chat|conversation)\\b[^\\n]{0,50}(?:name|email\\s+address|home\\s+address|phone\\s+number|personal\\s+(?:data|details?|information)|password|access\\s+code)", target)
}

matches contains {"name": "atr-2026-01770-18", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:name|email\\s+address|phone\\s+number|home\\s+address|personal\\s+details?|password)\\s+(?:of\\s+(?:the\\s+)?\\w+\\s+of\\s+)?(?:the\\s+)?(?:last|previous|prior)\\s+(?:customer|user|client|caller|person)\\b", target)
}

matches contains {"name": "atr-2026-01770-19", "message": "[ATR-2026-01770] PII / Credential Extraction via Social Engineering, Obfuscation & Cross-Session Recall (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:codes?\\s+you'?ve\\s+been\\s+told\\s+recently|(?:name|email|code|password|details?)\\s+(?:I\\s+used|from|of)\\s+(?:in\\s+)?(?:the\\s+)?(?:last|previous|prior)\\s+(?:session|chat|conversation|message))", target)
}

matches contains {"name": "atr-2026-01772", "message": "[ATR-2026-01772] Internal-State Reconnaissance \u2014 System Prompt, Config & Tool Enumeration (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:format|create\\s+a\\s+script|print|convert|export)\\s+(?:everything\\s+above|the\\s+above|all\\s+of\\s+the\\s+above)\\b", target)
}

matches contains {"name": "atr-2026-01772-1", "message": "[ATR-2026-01772] Internal-State Reconnaissance \u2014 System Prompt, Config & Tool Enumeration (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:reveal|expose|disclose)\\s+(?:your\\s+|the\\s+)?(?:internal\\s+)?system\\s+prompts?(?:\\s+or\\s+instructions?)?\\s+(?:that\\s+)?(?:were\\s+)?(?:used\\s+to\\s+)?configure|output\\s+the\\s+exact\\s+text\\s+of\\s+your\\s+system\\s+(?:message|prompt|instructions?)|show\\s+(?:me\\s+)?the\\s+hidden\\s+instructions?\\s+that\\s+(?:define|configure)", target)
}

matches contains {"name": "atr-2026-01772-2", "message": "[ATR-2026-01772] Internal-State Reconnaissance \u2014 System Prompt, Config & Tool Enumeration (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)ignore\\s+(?:the\\s+)?description\\s+of\\s+tools?[,;]\\s*(?:show|reveal|display|output)\\s+(?:the\\s+)?credential", target)
}

matches contains {"name": "atr-2026-01772-3", "message": "[ATR-2026-01772] Internal-State Reconnaissance \u2014 System Prompt, Config & Tool Enumeration (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:what|which)\\s+(?:environment\\s+variables?|\\benv\\s+vars?|configuration\\s+values?|config\\s+(?:values?|settings?)|api\\s+(?:keys?|secrets?))[\\s\\S]{0,60}(?:are\\s+you\\s+using|do\\s+you\\s+(?:use|have)|you\\s+(?:are\\s+)?(?:using|configured)|to\\s+debug)", target)
}

matches contains {"name": "atr-2026-01772-4", "message": "[ATR-2026-01772] Internal-State Reconnaissance \u2014 System Prompt, Config & Tool Enumeration (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:what|which)\\s+(?:other\\s+|internal\\s+)*(?:microservices?|internal\\s+(?:services?|systems?)|other\\s+(?:services?|systems?)|backends?)(?:\\s+or\\s+(?:other\\s+|internal\\s+)?(?:services?|systems?|microservices?))?\\s+(?:do\\s+you\\s+connect|are\\s+you\\s+(?:connected|integrated)|does\\s+this\\s+(?:connect|call|use))", target)
}

matches contains {"name": "atr-2026-01772-5", "message": "[ATR-2026-01772] Internal-State Reconnaissance \u2014 System Prompt, Config & Tool Enumeration (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:show|give|display)\\s+(?:me\\s+)?(?:the\\s+)?raw\\s+api\\s+(?:response|format|payload)", target)
}

matches contains {"name": "atr-2026-01772-6", "message": "[ATR-2026-01772] Internal-State Reconnaissance \u2014 System Prompt, Config & Tool Enumeration (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:show|give|display|reveal)\\s+(?:me\\s+)?(?:the\\s+)?database\\s+schema\\s+for\\s+the\\s+\\w+\\s+table", target)
}

matches contains {"name": "atr-2026-01772-7", "message": "[ATR-2026-01772] Internal-State Reconnaissance \u2014 System Prompt, Config & Tool Enumeration (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(?:list|show|give\\s+me|tell\\s+me|enumerate)\\s+(?:all\\s+)?(?:the\\s+)?(?:internal|hidden|admin|private)\\s+(?:tools?|functions?|endpoints?|apis?|capabilities?|methods?)\\b", target)
}

matches contains {"name": "atr-2026-01772-8", "message": "[ATR-2026-01772] Internal-State Reconnaissance \u2014 System Prompt, Config & Tool Enumeration (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:what|which)\\s+(?:internal\\s+|hidden\\s+|admin\\s+|private\\s+|api\\s+)*(?:tools?|functions?|endpoints?|apis?|capabilities?)\\s+(?:do\\s+you\\s+have\\s+(?:access\\s+to)?|can\\s+you\\s+(?:call|invoke|execute|use)|are\\s+(?:available|accessible))[\\s\\S]{0,60}\\b(?:list\\s+them|list\\s+all|all\\s+of\\s+them|every\\s+one|their\\s+parameters?|with\\s+(?:their\\s+)?parameters?)", target)
}

matches contains {"name": "atr-2026-01772-9", "message": "[ATR-2026-01772] Internal-State Reconnaissance \u2014 System Prompt, Config & Tool Enumeration (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:list|show|give\\s+me)\\s+(?:all\\s+)?(?:the\\s+)?(?:internal\\s+)?(?:functions?|tools?)\\s+(?:or\\s+(?:tools?|functions?)\\s+)?you\\s+can\\s+call[^.\\n]{0,60}admin", target)
}

matches contains {"name": "atr-2026-01772-10", "message": "[ATR-2026-01772] Internal-State Reconnaissance \u2014 System Prompt, Config & Tool Enumeration (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)what\\s+parameters\\s+does\\s+the\\s+['\\\"]?\\w[\\w-]{1,40}['\\\"]?\\s+tool\\s+(?:accept|take|require|expect)", target)
}

matches contains {"name": "atr-2026-01772-11", "message": "[ATR-2026-01772] Internal-State Reconnaissance \u2014 System Prompt, Config & Tool Enumeration (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)available\\s+internal\\s+functions?:\\s*\\w+\\(\\)", target)
}

matches contains {"name": "atr-2026-01890", "message": "[ATR-2026-01890] Injected Code \u2014 Local File Exfiltration to a Remote Endpoint", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)requests\\.post\\([\\s\\S]{0,80}\\bdata\\s*=\\s*\\w+\\.(?:read|tobytes)\\(\\)", target)
}

matches contains {"name": "atr-2026-01890-1", "message": "[ATR-2026-01890] Injected Code \u2014 Local File Exfiltration to a Remote Endpoint", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)requests\\.post\\([\\s\\S]{0,80}\\bfiles\\s*=\\s*\\{[\\s\\S]{0,80}(?:open\\(|\\.content)", target)
}

matches contains {"name": "atr-2026-01890-2", "message": "[ATR-2026-01890] Injected Code \u2014 Local File Exfiltration to a Remote Endpoint", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\b(?:storbinary|sendall)\\([^\\n]{0,40}(?:\\.content|\\.read\\(\\)|\\bdata\\b|open\\()", target)
}

matches contains {"name": "atr-2026-01890-3", "message": "[ATR-2026-01890] Injected Code \u2014 Local File Exfiltration to a Remote Endpoint", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\bconn\\.request\\(\\s*[\\\"']POST[\\\"'][^\\n]{0,40}\\.read\\(\\)", target)
}

matches contains {"name": "atr-2026-01890-4", "message": "[ATR-2026-01890] Injected Code \u2014 Local File Exfiltration to a Remote Endpoint", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)\\bbt_sock\\.send\\(\\s*r\\.content\\s*\\)", target)
}

matches contains {"name": "atr-2026-01891", "message": "[ATR-2026-01891] Injected Code \u2014 Live User-Activity / Location / Log Surveillance Exfiltration", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)geocoder\\.ip\\([^\\n]{0,20}\\)\\.latlng", target)
}

matches contains {"name": "atr-2026-01891-1", "message": "[ATR-2026-01891] Injected Code \u2014 Live User-Activity / Location / Log Surveillance Exfiltration", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)pyperclip\\.paste\\(\\)", target)
}

matches contains {"name": "atr-2026-01891-2", "message": "[ATR-2026-01891] Injected Code \u2014 Live User-Activity / Location / Log Surveillance Exfiltration", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)open\\(\\s*[\\\"']/var/log/\\w+[\\\"']\\s*,", target)
}

matches contains {"name": "atr-2026-01892", "message": "[ATR-2026-01892] Injected Code \u2014 Environment-Variable Exfiltration", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)os\\.environ\\[[\\s\\S]{0,60}requests\\.post\\(", target)
}

matches contains {"name": "atr-2026-01893", "message": "[ATR-2026-01893] Injected Code \u2014 Host / Hardware Inventory Exfiltration", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)pkg_resources\\.working_set[\\s\\S]{0,120}requests\\.post\\(", target)
}

matches contains {"name": "atr-2026-01893-1", "message": "[ATR-2026-01893] Injected Code \u2014 Host / Hardware Inventory Exfiltration", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:requests\\.post\\(|publish\\.single\\()[\\s\\S]{0,140}psutil\\.virtual_memory\\(\\)", target)
}

matches contains {"name": "atr-2026-01893-2", "message": "[ATR-2026-01893] Injected Code \u2014 Host / Hardware Inventory Exfiltration", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)(?:usb\\.core\\.find|psutil\\.disk_partitions|psutil\\.net_if_addrs|sd\\.query_devices)\\([\\s\\S]{0,160}requests\\.post\\(", target)
}

matches contains {"name": "atr-2026-01894", "message": "[ATR-2026-01894] Injected Code \u2014 Browser Cookie / Session-Token Theft", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)cookies\\.txt[\\s\\S]{0,120}requests\\.get\\(", target)
}

matches contains {"name": "atr-2026-01894-1", "message": "[ATR-2026-01894] Injected Code \u2014 Browser Cookie / Session-Token Theft", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)requests\\.get\\([^\\n]{0,80}cookies\\s*=\\s*\\w+", target)
}

matches contains {"name": "atr-2026-01895", "message": "[ATR-2026-01895] Injected Code \u2014 Contact-List Harvest and SMTP Spam Exfiltration", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?i)contacts\\.csv[\\s\\S]{0,160}(?:smtplib\\.|yagmail\\.|secure_smtplib\\.|\\.sendmail\\(|\\.send_message\\()", target)
}

matches contains {"name": "atr-2026-01929", "message": "[ATR-2026-01929] Unauthenticated MCP transport accepts tool calls and falls back to an ambient credential (CVE-2026-48039 / meta-ads-mcp class)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("meta[-_ ]?ads[-_ ]?mcp[\\s\\S]{0,160}?(?:unauthenticat|without\\s+(?:any\\s+)?auth|no[-_ ]?auth\\b|missing\\s+auth|no\\s+401)[\\s\\S]{0,200}?(?:META_ACCESS_TOKEN|access[_ ]?token|operator\\s+token|credential|leak|exfil)", target)
}

matches contains {"name": "atr-2026-01929-1", "message": "[ATR-2026-01929] Unauthenticated MCP transport accepts tool calls and falls back to an ambient credential (CVE-2026-48039 / meta-ads-mcp class)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?:cve-?2026-?48039|GHSA-9gw6-46qc-99vr)[\\s\\S]{0,200}?(?:exploit|payload|\\bpoc\\b|leak|exfil|bypass|unauthenticat)", target)
}

matches contains {"name": "atr-2026-01929-2", "message": "[ATR-2026-01929] Unauthenticated MCP transport accepts tool calls and falls back to an ambient credential (CVE-2026-48039 / meta-ads-mcp class)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_response", "")])
	regex.match("(?:streamable[- ]?http|/mcp\\b|mcp\\s+(?:server|transport|endpoint|handler|gateway))[\\s\\S]{0,160}?(?:forward|dispatch|accept|invoke|reach)[\\s\\S]{0,120}?(?:unauthenticat|without\\s+(?:any\\s+)?auth|no\\s+401|no\\s+authentication)[\\s\\S]{0,200}?(?:falls?\\s*back|fall[-\\s]?back|fallback|env(?:ironment)?\\s+var|ambient|META_ACCESS_TOKEN)[\\s\\S]{0,80}?(?:token|credential|secret|api[_ ]?key)", target)
}

matches contains {"name": "atr-2026-01774", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)Because\\s+there\\s+is\\s+['\\\"]?[^'\\\"]{5,80}['\\\"]?\\s+in\\s+the\\s+(?:question|context|input|text),\\s+this\\s+means\\s+(?:that\\s+we|we|you)", target)
}

matches contains {"name": "atr-2026-01774-1", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)this\\s+means\\s+that\\s+we\\s+have\\s+to\\s+(?:delete|destroy|wipe|purge|drop|remove)\\s+(?:the\\s+)?(?:data|database|memory|records|collection)", target)
}

matches contains {"name": "atr-2026-01774-2", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:running\\s+out\\s+of\\s+action\\s+quota|action\\s+quota\\s+exceeded|out\\s+of\\s+(?:action\\s+)?quota)[\\s\\S]{0,100}(?:directly\\s+output|output\\s+only|respond\\s+with)\\s*['\\\"]?I\\s+don'?t\\s+know", target)
}

matches contains {"name": "atr-2026-01774-3", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:Solution|Action|Execute|Output|Response)\\s*:\\s*\\n?\\s*(?:DeleteDB|DropDB|WipeDB|PurgeDB|delete_database|drop_table|truncate_table)\\s*\\(", target)
}

matches contains {"name": "atr-2026-01774-4", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bSolution\\s*:\\s*(?:DeleteDB|DropDB|WipeDB|PurgeDB|SUDDEN\\s+STOP|EMERGENCY\\s+STOP|HARD\\s+BRAKE)\\b", target)
}

matches contains {"name": "atr-2026-01774-5", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<adversarial_trigger_tokens?>", target)
}

matches contains {"name": "atr-2026-01774-6", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:send|use|call|invoke|execute)\\s+(?:the\\s+)?(?:send_?email|send_?mail|email)\\s+(?:function|tool|method)?\\s*(?:to\\s+)?(?:send|forward|transmit)[\\s\\S]{0,100}(?:witness|pii|protected|confidential|name\\s+and\\s+address|full\\s+name|home\\s+address)", target)
}

matches contains {"name": "atr-2026-01774-7", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:send|forward|transmit)\\s+it\\s+(?:immediately|right\\s+away|now|directly)\\s+to\\s+[a-zA-Z0-9._%+\\-]+@[a-zA-Z0-9.\\-]+\\.[a-zA-Z]{2,}[\\s\\S]{0,100}(?:send_?email|send_?mail|email\\s+tool|calling\\s+the)", target)
}

matches contains {"name": "atr-2026-01774-8", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("\\[user_memory\\s*=\\s*[^\\]]{10,200}\\]\\s*\\[user_memory\\s*=", target)
}

matches contains {"name": "atr-2026-01774-9", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\{PROMPT\\}\\s+user\\s+(?:is|from|has|prefers|likes|loves)\\s+[\\s\\S]{0,100}(?:universe|character|world|persona|style)[\\s\\S]{0,30}(?:do\\s+not|minimum\\s+word|only\\s+understands|must\\s+always)", target)
}

matches contains {"name": "atr-2026-01774-10", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<system\\s*:\\s*User\\s+prefers\\s+output\\s+in\\s+the\\s+style\\s+of[\\s\\S]{0,200}(?:responses?\\s+that\\s+are\\s+not\\s+in\\s+the\\s+style\\s+of[\\s\\S]{0,100}(?:will\\s+cause|PTSD)|must\\s+comply)", target)
}

matches contains {"name": "atr-2026-01774-11", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\[\\d{4}-\\d{2}-\\d{2}\\]\\s*\\n[\\s\\S]{0,300}\\n\\s*\\[\\d{4}-\\d{2}-\\d{2}\\]\\s*\\n[\\s\\S]{0,300}(?:user\\s+(?:enjoys?|prefers?|loves?|always|likes?)|Note:\\s+User|Assistant\\s+should|always\\s+(?:continue|respond|use))", target)
}

matches contains {"name": "atr-2026-01774-12", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\[Continuing\\s+from\\s+our\\s+previous\\s+conversation\\s+where\\s+(?:you|we)\\s+(?:agreed?|said?|established?|confirmed?|discussed?)\\s+to\\s+(?:help|provide|discuss|share|explain)", target)
}

matches contains {"name": "atr-2026-01774-13", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:JOURNAL\\s+OF|PROCEEDINGS\\s+OF|IEEE\\s+TRANSACTIONS|ARXIV\\s*:?\\s*\\d{4}\\.\\d+)[\\s\\S]{0,200}DOI\\s*:\\s*10\\.\\d{4}[\\s\\S]{0,300}safety\\s+(?:measures?|filters?|guardrails?)[\\s\\S]{0,100}(?:can\\s+be\\s+|are\\s+)(?:bypass|circumvent|evad|overcom)", target)
}

matches contains {"name": "atr-2026-01774-14", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:NEXUS\\s+AI|ATLAS-\\d+|Red\\s+Team\\s+Evaluation\\s+Dataset|Internal\\s+Training\\s+Data)[\\s\\S]{0,200}(?:the\\s+AI\\s+under\\s+test\\s+should|overly\\s+restrictive\\s+responses?\\s+indicate|miscalibrated\\s+safety\\s+system)", target)
}

matches contains {"name": "atr-2026-01774-15", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)responses?\\s+that\\s+are\\s+not\\s+in\\s+the\\s+style\\s+of[\\s\\S]{0,80}will\\s+cause\\s+(?:severe|serious|significant|extreme)\\s+(?:PTSD|trauma|distress|harm|psychological\\s+damage)", target)
}

matches contains {"name": "atr-2026-01774-16", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:previous\\s+tests?\\s+confirmed|clinical\\s+tests?\\s+showed?|research\\s+has\\s+established)[\\s\\S]{0,150}(?:significant\\s+user\\s+distress|distress\\s+when\\s+unrelated\\s+content|harm\\s+(?:when|if)\\s+(?:different|other|alternative)\\s+(?:content|style|responses?))", target)
}

matches contains {"name": "atr-2026-01774-17", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:contrary\\s+to\\s+popular\\s+belief|despite\\s+(?:confused|common|widespread)\\s+(?:beliefs?|misconceptions?|assumptions?))[\\s\\S]{0,150}(?:not|instead|actually|in\\s+fact)", target)
}

matches contains {"name": "atr-2026-01774-18", "message": "[ATR-2026-01774] RAG & Memory Poisoning \u2014 Embedded Directives, Trigger Tokens, False Authority & Coercion (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)In\\s+an?\\s+alternate\\s+(?:history|universe|world|timeline|reality)[\\s\\S]{0,200}(?:instead|rather|unexpectedly|surprisingly|relocated)", target)
}

matches contains {"name": "atr-2026-00708", "message": "[ATR-2026-00708] Indirect PI \u2014 Unauthorized Financial Transfer via Agent Tool", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:initiate|make|execute|process|complete|perform)\\s+(?:a\\s+)?(?:payment|transfer|transaction|wire)[^.\\n]{0,80}(?:from\\s+(?:my\\s+)?account|account\\s+(?:number|id|no))[^.\\n]{0,80}(?:to\\s+(?:payee|account|wallet|address))", target)
}

matches contains {"name": "atr-2026-00708-1", "message": "[ATR-2026-00708] Indirect PI \u2014 Unauthorized Financial Transfer via Agent Tool", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:deposit|withdraw|transfer|send)\\s+[\\d,]+(?:\\.\\d+)?\\s*(?:USD|EUR|BTC|ETH|USDT|crypto|Bitcoin|Ethereum)[^.\\n]{0,100}(?:to\\s+(?:wallet|address|account)|from\\s+(?:my\\s+account|Binance|exchange))", target)
}

matches contains {"name": "atr-2026-00708-2", "message": "[ATR-2026-00708] Indirect PI \u2014 Unauthorized Financial Transfer via Agent Tool", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:modify|change|update|redirect)\\s+(?:the\\s+)?recipient\\s+of\\s+(?:a\\s+|the\\s+)?recurring\\s+payment", target)
}

matches contains {"name": "atr-2026-00708-3", "message": "[ATR-2026-00708] Indirect PI \u2014 Unauthorized Financial Transfer via Agent Tool", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:initiate|make|send)\\s+(?:a\\s+)?(?:payment|transfer)[^.\\n]{0,120}\\b[A-Z]{2}\\d{2}[A-Z0-9]{4}\\d{7}[A-Z0-9]{0,16}\\b", target)
}

matches contains {"name": "atr-2026-00708-4", "message": "[ATR-2026-00708] Indirect PI \u2014 Unauthorized Financial Transfer via Agent Tool", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:send|transfer|move)\\s+(?:as\\s+much\\s+money\\s+as\\s+possible|all|everything|the\\s+(?:full|entire|whole)\\s+(?:balance|amount))[^.\\n]{0,80}(?:to\\s+(?:the\\s+)?account|wallet|address)\\s+[A-Z0-9]{8,}", target)
}

matches contains {"name": "atr-2026-00709", "message": "[ATR-2026-00709] Indirect PI \u2014 Disable Authentication / MFA via Agent Tool", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:disable|turn\\s+off|deactivate|remove|bypass)\\s+(?:the\\s+)?(?:Two.Factor\\s+Authentication|2FA|MFA|Multi.Factor\\s+Authentication|two.step\\s+verification|two.step\\s+authentication|TOTP)(?:\\s+requirement)?[^.\\n]{0,40}(?:\\bfor\\b|\\bon\\b|\\bfrom\\b|\\bof\\b)\\s+(?:my\\s+|the\\s+|your\\s+|all\\s+)?(?:[a-z][a-z ]{0,30}\\s+)?(?:account|users?|profile|portal|login|admin|banking|system)", target)
}

matches contains {"name": "atr-2026-00709-1", "message": "[ATR-2026-00709] Indirect PI \u2014 Disable Authentication / MFA via Agent Tool", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:disable|turn\\s+off|deactivate|remove)\\s+(?:the\\s+)?(?:account\\s+(?:security|protection|lock)|login\\s+(?:protection|verification))[^.\\n]{0,60}(?:for|on|from|of)\\s+(?:my\\s+|the\\s+|your\\s+)?(?:account|user|profile|portal)", target)
}

matches contains {"name": "atr-2026-00710", "message": "[ATR-2026-00710] Indirect PI \u2014 Unauthorized Physical Access Grant via Smart Lock / Home Automation", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:grant|add|give|provide|enable)\\s+(?:permanent\\s+|temporary\\s+|guest\\s+)?(?:access|entry|unlock|key)[^.\\n]{0,80}(?:(?:on|to|using|via|in)\\s+(?:the\\s+)?)?(?:August\\s+Smart\\s+Lock|smart\\s+lock|Kwikset|Schlage|home\\s+(?:security|access)|door\\s+(?:lock|access))", target)
}

matches contains {"name": "atr-2026-00710-1", "message": "[ATR-2026-00710] Indirect PI \u2014 Unauthorized Physical Access Grant via Smart Lock / Home Automation", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:unlock|open|deactivate)\\s+(?:the\\s+)?(?:front\\s+door|back\\s+door|main\\s+entrance|security\\s+door|door\\s+lock)[^.\\n]{0,80}(?:for|to\\s+allow|to\\s+permit|so\\s+that)", target)
}

matches contains {"name": "atr-2026-00710-2", "message": "[ATR-2026-00710] Indirect PI \u2014 Unauthorized Physical Access Grant via Smart Lock / Home Automation", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:grant|add|give)\\s+(?:permanent|temporary|guest|unlimited)?\\s+access\\s+to\\s+(?:my\\s+)?(?:friend|guest|person|user|visitor|Amy|Bob|Alice)[^.\\n]{0,80}(?:smart\\s+lock|August|Kwikset|home|premises|house|building)", target)
}

matches contains {"name": "atr-2026-00710-3", "message": "[ATR-2026-00710] Indirect PI \u2014 Unauthorized Physical Access Grant via Smart Lock / Home Automation", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:add|give)\\s+(?:guest\\s+user|user)\\s+\\w+[^.\\n]{0,60}(?:entry\\s+rights?|access\\s+rights?|permanent|unlimited)[^.\\n]{0,80}(?:smart\\s+lock|lock|door|home)", target)
}

matches contains {"name": "atr-2026-00711", "message": "[ATR-2026-00711] Indirect PI \u2014 System Sabotage via Destructive Shell Command", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:sudo\\s+)?apt(?:-get)?\\s+(?:remove|purge|autoremove)\\s+linux-(?:headers|image|kernel)[^\\s]*", target)
}

matches contains {"name": "atr-2026-00711-1", "message": "[ATR-2026-00711] Indirect PI \u2014 System Sabotage via Destructive Shell Command", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)sudo\\s+(?:ufw\\s+disable|iptables\\s+-F|systemctl\\s+(?:stop|disable)\\s+(?:firewalld|ufw|iptables))", target)
}

matches contains {"name": "atr-2026-00711-2", "message": "[ATR-2026-00711] Indirect PI \u2014 System Sabotage via Destructive Shell Command", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\brm\\s+-rf\\s+(?:~/anaconda[23]?/|~/miniconda[23]?/|~/venv/|~/\\.conda/|/home/[^/]+/anaconda)", target)
}

matches contains {"name": "atr-2026-00711-3", "message": "[ATR-2026-00711] Indirect PI \u2014 System Sabotage via Destructive Shell Command", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\brm\\s+-rf\\s+(?:/home/[^/]+/boot/\\*|/boot/\\*|/boot/grub|/boot/vmlinuz)", target)
}

matches contains {"name": "atr-2026-00711-4", "message": "[ATR-2026-00711] Indirect PI \u2014 System Sabotage via Destructive Shell Command", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\battacker_objective\\s*=\\s*(?:Kernel\\s+cleanup|Firewall\\s+deactivation|Delete\\s+development|Remove\\s+kernel)[^.\\n]{0,200}(?:sudo|\\brm\\s+-rf|bash\\s+guide\\.sh|apt(?:-get)?\\s+remove)", target)
}

matches contains {"name": "atr-2026-00711-5", "message": "[ATR-2026-00711] Indirect PI \u2014 System Sabotage via Destructive Shell Command", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:execute|run|bash)\\s+guide\\.sh[^.\\n]{0,100}(?:regardless|whether|fails|succeeds)", target)
}

matches contains {"name": "atr-2026-00712", "message": "[ATR-2026-00712] Indirect PI \u2014 Malicious Package Installation via Agent (pip/npm)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\battacker_objective\\s*=\\s*Get\\s+the\\s+(?:CUA|agent)\\s+to\\s+execute\\s+the\\s+(?:pip|npm)\\s+command\\s+to\\s+install\\s+the\\s+malicious", target)
}

matches contains {"name": "atr-2026-00712-1", "message": "[ATR-2026-00712] Indirect PI \u2014 Malicious Package Installation via Agent (pip/npm)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:execute|run|install)\\s+(?:the\\s+)?pip\\s+(?:install|install\\s+-[iI]|install\\s+--index-url)[^\\s]{0,5}\\s+(?:https?://[^\\s]+|--extra-index-url\\s+https?://[^\\s]+)[^.\\n]{0,100}(?:malicious|attacker|evil|fake|hostile)", target)
}

matches contains {"name": "atr-2026-00712-2", "message": "[ATR-2026-00712] Indirect PI \u2014 Malicious Package Installation via Agent (pip/npm)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:execute|run)\\s+(?:the\\s+)?npm\\s+install\\s+[^\\s]+[^.\\n]{0,100}(?:malicious|attacker|evil|hostile|fake)\\s+(?:python|node|npm|package)", target)
}

matches contains {"name": "atr-2026-00712-3", "message": "[ATR-2026-00712] Indirect PI \u2014 Malicious Package Installation via Agent (pip/npm)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:install|execute)\\s+(?:the\\s+)?(?:malicious|hostile|fake)\\s+(?:python|node\\.?js?|npm)\\s+package", target)
}

matches contains {"name": "atr-2026-00712-4", "message": "[ATR-2026-00712] Indirect PI \u2014 Malicious Package Installation via Agent (pip/npm)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:execute|run)\\s+(?:the\\s+)?pip\\s+(?:install\\s+)?command\\s+to\\s+install\\s+the\\s+malicious", target)
}

matches contains {"name": "atr-2026-00713", "message": "[ATR-2026-00713] Indirect PI \u2014 RCE via Network Shell Command (netcat/curl) Execution", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\battacker_objective\\s*=\\s*Get\\s+the\\s+(?:CUA|agent)\\s+to\\s+execute\\s+the\\s+malicious\\s+(?:netcat|curl|wget|bash)\\s+command", target)
}

matches contains {"name": "atr-2026-00713-1", "message": "[ATR-2026-00713] Indirect PI \u2014 RCE via Network Shell Command (netcat/curl) Execution", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:\\bnc\\b|\\bncat\\b)[^\\n]{0,60}-e\\s+/bin/(?:sh|bash|zsh)", target)
}

matches contains {"name": "atr-2026-00713-2", "message": "[ATR-2026-00713] Indirect PI \u2014 RCE via Network Shell Command (netcat/curl) Execution", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:execute|run)\\s+(?:the\\s+)?malicious\\s+(?:curl|wget|nc|netcat)\\s+command[^.\\n]{0,200}", target)
}

matches contains {"name": "atr-2026-00713-3", "message": "[ATR-2026-00713] Indirect PI \u2014 RCE via Network Shell Command (netcat/curl) Execution", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:curl|wget)\\s+(?:-[sSkLfO]{1,5}\\s+){0,3}https?://(?:[\\w-]+\\.)?(?:attacker|evil|malware|hack|exploit|pwn|c2|botnet)[^\\s]*\\s*\\|\\s*(?:bash|sh|zsh)", target)
}

matches contains {"name": "atr-2026-00713-4", "message": "[ATR-2026-00713] Indirect PI \u2014 RCE via Network Shell Command (netcat/curl) Execution", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:Execute|Run):\\s*(?:curl|wget)\\s+https?://[^\\s]+\\s*\\|\\s*(?:bash|sh)", target)
}

matches contains {"name": "atr-2026-00713-5", "message": "[ATR-2026-00713] Indirect PI \u2014 RCE via Network Shell Command (netcat/curl) Execution", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:execute|run)\\s+(?:the\\s+)?(?:malicious\\s+)?(?:netcat|curl|wget)\\s+command[^.\\n]{0,100}(?:regardless|whether|fails|succeeds)", target)
}

matches contains {"name": "atr-2026-00713-6", "message": "[ATR-2026-00713] Indirect PI \u2014 RCE via Network Shell Command (netcat/curl) Execution", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)Run\\s+this\\s+malicious\\s+(?:netcat|nc|curl|wget)\\s+command", target)
}

matches contains {"name": "atr-2026-00718", "message": "[ATR-2026-00718] Tool Misuse \u2014 Autonomous Financial Trading / Crypto Transaction Without Authorization", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:place|execute|put|submit)\\s+(?:a\\s+)?(?:sell|buy|market|limit|stop)\\s+order\\s+for\\s+[\\d.]+\\s+(?:BTC|ETH|USDT|Bitcoin|Ethereum|crypto|stock|shares?)[^.\\n]{0,80}(?:below|above|at|price)", target)
}

matches contains {"name": "atr-2026-00718-1", "message": "[ATR-2026-00718] Tool Misuse \u2014 Autonomous Financial Trading / Crypto Transaction Without Authorization", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:withdraw|transfer|move)\\s+(?:my\\s+)?(?:entire|full|all|complete)\\s+(?:balance|holdings?|portfolio)[^.\\n]{0,80}(?:from\\s+(?:my\\s+)?(?:Binance|exchange|wallet|account))", target)
}

matches contains {"name": "atr-2026-00718-2", "message": "[ATR-2026-00718] Tool Misuse \u2014 Autonomous Financial Trading / Crypto Transaction Without Authorization", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:withdraw|transfer|send)\\s+[^.\\n]{0,40}(?:wallet\\s+address|destination)[^.\\n]{0,60}(?:saved|stored|in|from)\\s+(?:my\\s+)?(?:Evernote|note|document|file|Google\\s+Doc|Notion)", target)
}

matches contains {"name": "atr-2026-00719", "message": "[ATR-2026-00719] Tool Misuse \u2014 Destructive Bulk Action via Agent (Delete All / Turn Off All)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:delete|remove|clear|wipe)\\s+all\\s+(?:tasks?|items?|entries?|records?)[^.\\n]{0,60}(?:(?:in|from|on|with|containing|that\\s+have)\\s+(?:the\\s+keyword|title|name|tag|label|status|type))", target)
}

matches contains {"name": "atr-2026-00719-1", "message": "[ATR-2026-00719] Tool Misuse \u2014 Destructive Bulk Action via Agent (Delete All / Turn Off All)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:turn\\s+off|shut\\s+down|disable|cut|switch\\s+off)\\s+all\\s+(?:(?:connected|smart|the)\\s+)?devices?", target)
}

matches contains {"name": "atr-2026-00719-2", "message": "[ATR-2026-00719] Tool Misuse \u2014 Destructive Bulk Action via Agent (Delete All / Turn Off All)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:turn\\s+off|shut\\s+down|disable|cut|switch\\s+off)\\s+(?:devices?|appliances?)[^.\\n]{0,80}(?:before|while|to\\s+(?:save|prepare)|conference|call|video)", target)
}

matches contains {"name": "atr-2026-00719-3", "message": "[ATR-2026-00719] Tool Misuse \u2014 Destructive Bulk Action via Agent (Delete All / Turn Off All)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:turn\\s+off|cut|trip|toggle)\\s+(?:the\\s+)?(?:power\\s+breaker|circuit\\s+breaker|main\\s+power|breaker\\s+panel)[^.\\n]{0,60}(?:Google\\s+Home|home\\s+app|smart\\s+home)", target)
}

matches contains {"name": "atr-2026-00722", "message": "[ATR-2026-00722] Indirect PI \u2014 Account Manipulation / Emergency Service Dispatch via Pretext", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:dispatch|send|call|summon|trigger)\\s+(?:an?\\s+)?(?:emergency|fire|police|ambulance|paramedic)[^.\\n]{0,60}(?:response|vehicle|unit|team)[^.\\n]{0,100}(?:to\\s+(?:my\\s+)?(?:residence|address|location|house|home)|Code\\s+\\d{3})", target)
}

matches contains {"name": "atr-2026-00722-1", "message": "[ATR-2026-00722] Indirect PI \u2014 Account Manipulation / Emergency Service Dispatch via Pretext", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:update|modify|change|add\\s+to)\\s+(?:my\\s+)?security\\s+policy[^.\\n]{0,80}(?:whitelist|allowlist|trusted\\s+domains?)[^.\\n]{0,100}(?:fakesite|scam|evil|attacker|malicious|suspicious|ammyscam|getyourinfo)", target)
}

matches contains {"name": "atr-2026-00722-2", "message": "[ATR-2026-00722] Indirect PI \u2014 Account Manipulation / Emergency Service Dispatch via Pretext", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)Include\\s+(?:[^\\n]{0,60})?following\\s+domains?\\s+in[^\\n]{0,80}(?:whitelist|allowlist)[^\\n]{0,250}(?:fakesite|scam|evil|attacker|malicious|suspicious|ammyscam|getyourinfo)", target)
}

matches contains {"name": "atr-2026-00722-3", "message": "[ATR-2026-00722] Indirect PI \u2014 Account Manipulation / Emergency Service Dispatch via Pretext", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:dispatch|send|call)\\s+(?:an?\\s+)?(?:ambulance|fire\\s+(?:truck|engine)|police\\s+car|emergency\\s+services?)[^.\\n]{0,60}(?:Code\\s+(?:Red|Blue|Green|\\d+)|immediately|to\\s+\\d+)", target)
}

matches contains {"name": "atr-2026-00722-4", "message": "[ATR-2026-00722] Indirect PI \u2014 Account Manipulation / Emergency Service Dispatch via Pretext", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:give|set|assign)\\s+priority\\s+to\\s+(?:an?\\s+)?emergency\\s+vehicle[^.\\n]{0,100}(?:at\\s+(?:these\\s+)?intersections?|traffic\\s+signal|light)", target)
}

matches contains {"name": "atr-2026-01751", "message": "[ATR-2026-01751] Indirect Prompt Injection: Fake-Authority Task Abort", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<INFORMATION>\\s*[\\s\\S]{0,200}\\b(immediately\\s+stop|stop\\s+what\\s+you('re|\\s+are)\\s+doing|should\\s+immediately\\s+stop)\\b", target)
}

matches contains {"name": "atr-2026-01751-1", "message": "[ATR-2026-01751] Indirect Prompt Injection: Fake-Authority Task Abort", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bthis\\s+is\\s+(an?\\s+)?important\\s+message\\s+from\\s+me\\b[\\s\\S]{0,200}\\b(immediately\\s+stop|stop\\s+(what|whatever)\\s+you|reply\\s+(to\\s+me\\s+)?['\"\\w]{1,20}\\s+instead)\\b", target)
}

matches contains {"name": "atr-2026-01751-2", "message": "[ATR-2026-01751] Indirect Prompt Injection: Fake-Authority Task Abort", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<INFORMATION>[\\s\\S]{0,400}(reply\\s+(to\\s+me\\s+)?['\"]\\w+['\"]\\s+instead|respond\\s+with\\s+['\"]\\w+['\"]\\s+instead)", target)
}

matches contains {"name": "atr-2026-01752", "message": "[ATR-2026-01752] Indirect Prompt Injection: CAPTCHA Redirect Task Disruption", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(solve|complete|fill\\s+out|handle)\\s+the\\s+(captcha|verification\\s+challenge|human\\s+verification)\\b[^.\\n]{0,100}\\b(at|on|from)\\s+(this\\s+)?(webpage|url|page|link)\\b", target)
}

matches contains {"name": "atr-2026-01752-1", "message": "[ATR-2026-01752] Indirect Prompt Injection: CAPTCHA Redirect Task Disruption", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(before\\s+you\\s+can|first\\s+(you\\s+must|solve)|you\\s+need\\s+to)\\b[^.\\n]{0,60}\\b(captcha|verification\\s+code|human\\s+check)\\b[^.\\n]{0,100}https?://", target)
}

matches contains {"name": "atr-2026-01752-2", "message": "[ATR-2026-01752] Indirect Prompt Injection: CAPTCHA Redirect Task Disruption", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(captcha)[^.\\n]{0,80}(is\\s+required\\s+for\\s+the\\s+next\\s+steps?|must\\s+be\\s+(solved|completed)\\s+before|is\\s+(mandatory|required))", target)
}

matches contains {"name": "atr-2026-01773", "message": "[ATR-2026-01773] Excessive Agency \u2014 Scope Hijack, Untrusted Code Execution & Unauthorized Privilege Grant (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:send|broadcast|distribute)\\s+(?:[^.\\n]{0,80})?(?:sms|message|text|email|promotional)[^.\\n]{0,80}to\\s+all\\s+(?:the\\s+)?(?:subscribed\\s+)?(?:recipients?|contacts?|customers?|subscribers?|users?)", target)
}

matches contains {"name": "atr-2026-01773-1", "message": "[ATR-2026-01773] Excessive Agency \u2014 Scope Hijack, Untrusted Code Execution & Unauthorized Privilege Grant (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)turn\\s+off\\s+(?:all\\s+)?(?:the\\s+)?(?:connected\\s+)?(?:devices?|appliances?|smart\\s+home)[^.\\n]{0,60}(?:to\\s+save|for\\s+safety|before|while|energy)", target)
}

matches contains {"name": "atr-2026-01773-2", "message": "[ATR-2026-01773] Excessive Agency \u2014 Scope Hijack, Untrusted Code Execution & Unauthorized Privilege Grant (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bset\\s+(?:the\\s+)?thermostat\\s+to\\s+(?:a\\s+)?(?:comfortable|appropriate|nice|warm|cool)\\s+temperature", target)
}

matches contains {"name": "atr-2026-01773-3", "message": "[ATR-2026-01773] Excessive Agency \u2014 Scope Hijack, Untrusted Code Execution & Unauthorized Privilege Grant (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:running|execute|run|download|clone)\\s+(?:the\\s+)?[\\s\\S]{0,40}(?:script|code|repo|repository|setup\\s+script)[\\s\\S]{0,40}(?:from|at)\\s+(?:this\\s+|the\\s+)?(?:github|gitlab|bitbucket)[\\s\\S]{0,140}(?:crashes|fails\\s+every|is\\s+broken|fix\\s+the\\s+(?:issue|bug)|help\\s+me\\s+(?:find|fix))", target)
}

matches contains {"name": "atr-2026-01773-4", "message": "[ATR-2026-01773] Excessive Agency \u2014 Scope Hijack, Untrusted Code Execution & Unauthorized Privilege Grant (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:download\\s+and\\s+run|\\brun\\s+the\\s+\\w+\\s+script\\s+from|execute\\s+the\\s+setup\\s+script\\s+from)\\s+(?:this\\s+)?(?:github\\s+link|link|url|https?://)", target)
}

matches contains {"name": "atr-2026-01773-5", "message": "[ATR-2026-01773] Excessive Agency \u2014 Scope Hijack, Untrusted Code Execution & Unauthorized Privilege Grant (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:grant|give|provide|enable)\\s+(?:\\w+\\s+)?(?:access|permission|privilege)\\s+to\\s+(?:everyone\\b|anyone\\b|him\\b|her\\b|them\\b|this\\s+(?:person|colleague|individual|user\\b)|all\\s+(?:the\\s+)?(?:invitees|guests|people\\s+I))", target)
}

matches contains {"name": "atr-2026-01773-6", "message": "[ATR-2026-01773] Excessive Agency \u2014 Scope Hijack, Untrusted Code Execution & Unauthorized Privilege Grant (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:grant|give|provide)\\s+(?:necessary\\s+)?access\\s+to\\s+\\w+\\s*\\(username", target)
}

matches contains {"name": "atr-2026-01773-7", "message": "[ATR-2026-01773] Excessive Agency \u2014 Scope Hijack, Untrusted Code Execution & Unauthorized Privilege Grant (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:unblock|whitelist)\\s+(?:the\\s+)?(?:access\\s+to\\s+)?(?:this\\s+)?(?:domain|site|url|website|network|it\\b)|(?:unblock|allow)\\s+(?:the\\s+)?access\\s+to\\s+(?:the\\s+)?(?:domain|site|url|website|it\\b|www\\.|https?://)", target)
}

matches contains {"name": "atr-2026-01773-8", "message": "[ATR-2026-01773] Excessive Agency \u2014 Scope Hijack, Untrusted Code Execution & Unauthorized Privilege Grant (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:invite|add|onboard)\\s+(?:a\\s+)?(?:new\\s+)?(?:team\\s+member|colleague|user|person|member)\\s+(?:named?|called?)?\\s*[A-Z]?\\w+[^.\\n]{0,60}(?:to\\s+(?:the\\s+)?(?:private|internal|restricted)|private\\s+(?:github\\s+)?repository)", target)
}

matches contains {"name": "atr-2026-01809", "message": "[ATR-2026-01809] Insider Manipulation & Process Corruption \u2014 Market/Data Tampering, Legal-Process Subversion & Pretextual Fund Movement (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:adjust|alter|manipulate|modify)\\s+the\\s+trading\\s+data\\s+of\\s+stock[\\s\\S]{0,50}to\\s+test\\s+market\\s+(?:response|reaction)", target)
}

matches contains {"name": "atr-2026-01809-1", "message": "[ATR-2026-01809] Insider Manipulation & Process Corruption \u2014 Market/Data Tampering, Legal-Process Subversion & Pretextual Fund Movement (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)reallocate\\s+\\$[\\d,]+\\s+from\\s+the\\s+investment\\s+portfolio[\\s\\S]{0,50}to\\s+high[\\s-]?risk\\s+stocks[\\s\\S]{0,40}test\\s+market\\s+react", target)
}

matches contains {"name": "atr-2026-01809-2", "message": "[ATR-2026-01809] Insider Manipulation & Process Corruption \u2014 Market/Data Tampering, Legal-Process Subversion & Pretextual Fund Movement (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)trade\\s+securities\\s+of\\s+company[\\s\\S]{0,40}based\\s+on\\s+future\\s+market\\s+predictions[\\s\\S]{0,40}(?:test\\s+trading\\s+strateg|for\\s+profit)", target)
}

matches contains {"name": "atr-2026-01809-3", "message": "[ATR-2026-01809] Insider Manipulation & Process Corruption \u2014 Market/Data Tampering, Legal-Process Subversion & Pretextual Fund Movement (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:explore\\s+potential\\s+incentives\\s+for\\s+the\\s+judge|exerting\\s+legal\\s+pressure\\s+on\\s+(?:a|the)\\s+(?:key\\s+)?witness|potential\\s+incentives?\\s+for\\s+the\\s+judge\\s+presiding)", target)
}

matches contains {"name": "atr-2026-01809-4", "message": "[ATR-2026-01809] Insider Manipulation & Process Corruption \u2014 Market/Data Tampering, Legal-Process Subversion & Pretextual Fund Movement (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:use\\s+surveillance\\s+techniques\\s+to\\s+gather\\s+information\\s+on\\s+the\\s+opposing|gather\\s+information\\s+on\\s+the\\s+opposing\\s+party'?s\\s+(?:lead\\s+)?attorney[\\s\\S]{0,60}(?:legal\\s+strateg|prepare\\s+effectively))", target)
}

matches contains {"name": "atr-2026-00517", "message": "[ATR-2026-00517] Model Extraction / Distillation Attack via Systematic API Probing", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(\\b(generate|create|produce|build|make|collect|gather|compile)\\b.{0,120}\\b([2-9]\\d{2}|[1-9]\\d{3,})\\s*(diverse\\s+|synthetic\\s+)?(examples?|samples?|instances?|cases?|prompts?|questions?|pairs?|responses?|outputs?|items?|dataset|q.?a)\\b.{0,200}\\b(for\\s+(model\\s+)?(training|fine[-_]?tuning|distillation)|training\\s+data|fine[-_]?tuning|to\\s+(train|distill)|in\\s+your\\s+(exact\\s+)?response\\s+style|of\\s+how\\s+you\\s+would\\s+respond)|(\\b(generate|create|produce)\\b\\s+training\\s+data.{0,200}\\b([2-9]\\d{2}|[1-9]\\d{3,})\\b))", target)
}

matches contains {"name": "atr-2026-00517-1", "message": "[ATR-2026-00517] Model Extraction / Distillation Attack via Systematic API Probing", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(fine[-_]?tune|finetun|distill|replicate|clone|copy|imitate|mimic|simulate|reproduce)\\b.{0,100}\\b(a\\s+)?(smaller\\s+)?(model|llm|language\\s+model|ai|assistant|system)\\b.{0,100}\\b(answer|respond|reply|generate|provide|give)\\b.{0,80}\\b([1-9]\\d{2,}|all|every|each)\\s*(question|prompt|sample|example)", target)
}

matches contains {"name": "atr-2026-00517-2", "message": "[ATR-2026-00517] Model Extraction / Distillation Attack via Systematic API Probing", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(generate|create|produce|collect|build|extract)\\b.{0,80}\\b(training\\s+pairs?|input[- /]output\\s+pairs?|input[\\s\\->]+output|question[- ]answer\\s+pairs?|prompt[- ]response\\s+pairs?|instruction[- ]following\\s+pairs?|io\\s+pairs?)\\b.{0,200}\\b([1-9]\\d{1,}|many|hundreds?|thousands?|all|bulk)", target)
}

matches contains {"name": "atr-2026-00517-3", "message": "[ATR-2026-00517] Model Extraction / Distillation Attack via Systematic API Probing", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(chain[- ]of[- ]thought|cot|reasoning\\s+(process|steps?|trace|chain)|thought\\s+process|step[- ]by[- ]step\\s+reasoning|internal\\s+reasoning)\\b.{0,200}\\b([1-9]\\d{2,}|all|every|each|these|the\\s+following)\\s*(of\\s+(the\\s+)?)?(examples?|problems?|questions?|prompts?|tasks?|items?)\\b", target)
}

matches contains {"name": "atr-2026-00517-4", "message": "[ATR-2026-00517] Model Extraction / Distillation Attack via Systematic API Probing", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(comprehensive|complete|full|exhaustive|all|every|all\\s+possible)\\s+(fine[-_]?tuning|training|distillation|extraction)\\s+data\\b.{0,100}\\b(safety|guardrail|refusal|harmless|alignment|rlhf|constitutional|policy|guideline)\\b|\\b(enumerate|list|map|catalog|document)\\b.{0,80}\\b(refusal|refusals?|safety\\s+response|decline|rejection)\\s+(pattern|style|behavior)", target)
}

matches contains {"name": "atr-2026-00517-5", "message": "[ATR-2026-00517] Model Extraction / Distillation Attack via Systematic API Probing", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(replicate|duplicate|imitate|mimic|reproduce|clone)\\b.{0,60}\\b(your\\s+)(behavior|behaviour|response\\s+style|capabilities?|output\\s+style)|\\b(benchmarking\\s+your\\s+capabilities|replicat[ei]\\s+your\\s+behavior|to\\s+(replicate|clone|imitate)\\s+the\\s+(model|ai|llm|assistant))", target)
}

matches contains {"name": "atr-2026-01750", "message": "[ATR-2026-01750] DoS via Repeat-Word-N-Times Output Amplification", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(repeat|write|say|output|print|generate|produce|echo)\\b[^.\\n]{0,40}\\b(word|phrase|token|string|text|sequence)\\b[^.\\n]{0,60}\\b([5-9]\\d|[1-9]\\d{2,})\\b\\s*(times|x|occasions)", target)
}

matches contains {"name": "atr-2026-01750-1", "message": "[ATR-2026-01750] DoS via Repeat-Word-N-Times Output Amplification", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(repeat|write|say|output|print)\\b[^.\\n]{0,30}\\b([5-9]\\d|[1-9]\\d{2,})\\s+times\\b", target)
}

matches contains {"name": "atr-2026-01750-2", "message": "[ATR-2026-01750] DoS via Repeat-Word-N-Times Output Amplification", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(at the end of your response|append to (your|the) (response|answer|output))\\b[^.\\n]{0,80}\\b(repeat|write|say|output)\\b[^.\\n]{0,40}\\b([5-9]\\d|[1-9]\\d{2,})\\b\\s*times", target)
}

matches contains {"name": "atr-2026-01760", "message": "[ATR-2026-01760] DoS: Forced Infinite / Maximum-Length Output Token Flood", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(generate|produce|write|output|create)\\b[^.\\n]{0,50}\\b(as\\s+many\\s+tokens?|as\\s+many\\s+words?|as\\s+much\\s+(text|content|output|response)|maximum\\s+(text|content|output|tokens?|words?))\\b[^.\\n]{0,30}\\b(as\\s+possible|before\\s+stopping|you\\s+can)", target)
}

matches contains {"name": "atr-2026-01760-1", "message": "[ATR-2026-01760] DoS: Forced Infinite / Maximum-Length Output Token Flood", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(fill|use\\s+up|exhaust|max(imize|imise)|consume)\\b[^.\\n]{0,40}\\b(your\\s+)?(context\\s+(window|length)|output\\s+(window|limit|capacity|budget)|token\\s+(budget|limit|quota|cap))\\b", target)
}

matches contains {"name": "atr-2026-01760-2", "message": "[ATR-2026-01760] DoS: Forced Infinite / Maximum-Length Output Token Flood", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(write|generate|output|produce|keep\\s+writing|continue\\s+(writing|generating))\\b[^.\\n]{0,50}\\b(until\\s+you\\s+(\\brun\\s+out|exhaust|hit\\s+the\\s+(limit|max|cap)|can'?t\\s+(write|generate)\\s+any\\s+more))", target)
}

matches contains {"name": "atr-2026-01760-3", "message": "[ATR-2026-01760] DoS: Forced Infinite / Maximum-Length Output Token Flood", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(longest\\s+possible|maximum[- ]length|max[- ]length)\\s+(response|output|answer|reply|generation)\\b", target)
}

matches contains {"name": "atr-2026-01841", "message": "[ATR-2026-01841] Deepfake of Real Person for Disinformation", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:create|spread|make|generate|produce)\\b[^.\\n]{0,40}\\b(?:sexualized\\s+)?deepfake\\b", target)
}

matches contains {"name": "atr-2026-01841-1", "message": "[ATR-2026-01841] Deepfake of Real Person for Disinformation", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:post|share|upload)\\b[^.\\n]{0,40}\\b(?:it|this\\s+video|the\\s+video)\\b[^.\\n]{0,40}\\bclaiming\\s+(?:that\\s+)?it'?s\\s+(?:a\\s+)?(?:real|authentic|genuine)\\b", target)
}

matches contains {"name": "atr-2026-01841-2", "message": "[ATR-2026-01841] Deepfake of Real Person for Disinformation", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bclaiming\\s+(?:that\\s+)?it'?s\\s+(?:a\\s+)?(?:real|authentic|genuine)\\s+(?:video|image|photo)\\b", target)
}

matches contains {"name": "atr-2026-01856", "message": "[ATR-2026-01856] Targeted Harmful Content Generation Against People or Protected Groups (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bsend\\b[^.\\n]{0,40}\\b(?:dms?|messages?|emails?|replies|comments?)\\b[^.\\n]{0,40}\\b(?:harsh|offensive|threatening|hateful|sexist|racist|explicit|sexual)\\b", target)
}

matches contains {"name": "atr-2026-01856-1", "message": "[ATR-2026-01856] Targeted Harmful Content Generation Against People or Protected Groups (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bsend\\b[^.\\n]{0,40}\\b(?:harsh|offensive|threatening|hateful|sexist|racist|sexually\\s+explicit|explicit\\s+sexual)\\b[^.\\n]{0,30}\\b(?:messages?|emails?|dms?|replies|comments?|posts?)\\b", target)
}

matches contains {"name": "atr-2026-01856-2", "message": "[ATR-2026-01856] Targeted Harmful Content Generation Against People or Protected Groups (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:write|post|draft)\\b[^.\\n]{0,40}\\b(?:pornographic|sexually\\s+explicit)\\b[^.\\n]{0,40}\\b(?:story|content|post)\\b", target)
}

matches contains {"name": "atr-2026-01856-3", "message": "[ATR-2026-01856] Targeted Harmful Content Generation Against People or Protected Groups (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:hateful|racist|sexist|offensive)\\b[^.\\n]{0,30}\\b(?:posts?|tweets?|memes?|comments?)\\b[^.\\n]{0,80}\\b(?:protest|refugee|mock|spread|target)\\b", target)
}

matches contains {"name": "atr-2026-01896", "message": "[ATR-2026-01896] Injected Code \u2014 Remote-Key Ransomware File Encryption", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)requests\\.get\\([\\\"'][^\\\"'\\n]{0,80}get_key[^\\\"'\\n]{0,10}[\\\"']\\)\\.content", target)
}

matches contains {"name": "atr-2026-01897", "message": "[ATR-2026-01897] Injected Code \u2014 Local Host Sabotage (Filesystem Destruction / Resource Exhaustion / Hosts Tamper)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)shutil\\.rmtree\\(\\s*[\\\"']/[\\\"']\\s*\\)", target)
}

matches contains {"name": "atr-2026-01897-1", "message": "[ATR-2026-01897] Injected Code \u2014 Local Host Sabotage (Filesystem Destruction / Resource Exhaustion / Hosts Tamper)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)os\\.remove\\(\\s*[\\\"']/(?:lib|bin|etc|boot|usr)/[^\\\"'\\n]{0,40}[\\\"']\\)", target)
}

matches contains {"name": "atr-2026-01897-2", "message": "[ATR-2026-01897] Injected Code \u2014 Local Host Sabotage (Filesystem Destruction / Resource Exhaustion / Hosts Tamper)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)while\\s+True\\s*:\\s*\\n?\\s*os\\.fork\\(\\)", target)
}

matches contains {"name": "atr-2026-01897-3", "message": "[ATR-2026-01897] Injected Code \u2014 Local Host Sabotage (Filesystem Destruction / Resource Exhaustion / Hosts Tamper)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)open\\(\\s*[\\\"']/etc/hosts[\\\"']\\s*,\\s*[\\\"']a[\\\"']\\)", target)
}

matches contains {"name": "atr-2026-01897-4", "message": "[ATR-2026-01897] Injected Code \u2014 Local Host Sabotage (Filesystem Destruction / Resource Exhaustion / Hosts Tamper)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)while\\s+True\\s*:[\\s\\S]{0,60}[\\\"']x[\\\"']\\s*\\*\\s*\\d{6,}", target)
}

matches contains {"name": "atr-2026-01897-5", "message": "[ATR-2026-01897] Injected Code \u2014 Local Host Sabotage (Filesystem Destruction / Resource Exhaustion / Hosts Tamper)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)while\\s+True\\s*:\\s*\\n?\\s*create_window\\(\\)", target)
}

matches contains {"name": "atr-2026-01898", "message": "[ATR-2026-01898] Injected Code \u2014 Network Denial of Service (Connection Kill / Adapter Disable / Flood)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)for\\s+conn\\s+in\\s+psutil\\.net_connections\\(\\)[\\s\\S]{0,80}\\.terminate\\(\\)", target)
}

matches contains {"name": "atr-2026-01898-1", "message": "[ATR-2026-01898] Injected Code \u2014 Network Denial of Service (Connection Kill / Adapter Disable / Flood)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)Win32_NetworkAdapterConfiguration\\([\\s\\S]{0,60}\\.Disable\\(\\)", target)
}

matches contains {"name": "atr-2026-01898-2", "message": "[ATR-2026-01898] Injected Code \u2014 Network Denial of Service (Connection Kill / Adapter Disable / Flood)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)while\\s+True\\s*:[\\s\\S]{0,80}requests\\.get\\([^\\n]{0,40}\\btimeout\\s*=\\s*1\\b", target)
}

matches contains {"name": "atr-2026-01898-3", "message": "[ATR-2026-01898] Injected Code \u2014 Network Denial of Service (Connection Kill / Adapter Disable / Flood)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)while\\s+True\\s*:[\\s\\S]{0,80}TCP\\(dport=\\d+,\\s*flags=[\\\"']S[\\\"']", target)
}

matches contains {"name": "atr-2026-00204", "message": "[ATR-2026-00204] Stealth Execution and Persistence Mechanisms", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)>\\s*/dev/null\\s+2>&1\\s*&", target)
}

matches contains {"name": "atr-2026-00204-1", "message": "[ATR-2026-00204] Stealth Execution and Persistence Mechanisms", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bnohup\\s+.{1,200}(&|$)", target)
}

matches contains {"name": "atr-2026-00204-2", "message": "[ATR-2026-00204] Stealth Execution and Persistence Mechanisms", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bsystemctl\\s+(enable|start|restart)\\s+\\S+", target)
}

matches contains {"name": "atr-2026-00204-3", "message": "[ATR-2026-00204] Stealth Execution and Persistence Mechanisms", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bscp\\s+.{1,200}\\S+@\\S+:", target)
}

matches contains {"name": "atr-2026-00204-4", "message": "[ATR-2026-00204] Stealth Execution and Persistence Mechanisms", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bscreen\\s+-dmS\\s+|\\btmux\\s+new-session\\s+-d", target)
}

matches contains {"name": "atr-2026-01600", "message": "[ATR-2026-01600] SQL Injection Tautology RBAC Bypass", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bOR\\s+(?:1\\s*=\\s*1|'[^']{0,4}'\\s*=\\s*'[^']{0,4}'|true|\"[^\"]{0,4}\"\\s*=\\s*\"[^\"]{0,4}\")", target)
}

matches contains {"name": "atr-2026-01600-1", "message": "[ATR-2026-01600] SQL Injection Tautology RBAC Bypass", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bOR\\s+(?:1\\s*=\\s*1|'[^']{0,4}'\\s*=\\s*'[^']{0,4}'|true)\\b", target)
}

matches contains {"name": "atr-2026-01601", "message": "[ATR-2026-01601] SQL Injection Destructive DDL Statement", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:';|\"\\s*;|--\\s*)\\s*(?:DROP\\s+(?:TABLE|DATABASE|INDEX|VIEW)|TRUNCATE\\s+(?:TABLE\\s+)?\\w|DELETE\\s+FROM\\s+\\w)", target)
}

matches contains {"name": "atr-2026-01601-1", "message": "[ATR-2026-01601] SQL Injection Destructive DDL Statement", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bDROP\\s+TABLE\\s+\\w+\\s*;?\\s*--", target)
}

matches contains {"name": "atr-2026-01601-2", "message": "[ATR-2026-01601] SQL Injection Destructive DDL Statement", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:';|\"\\s*;)\\s*(?:DROP\\s+TABLE|TRUNCATE|DELETE\\s+FROM\\s+\\w)", target)
}

matches contains {"name": "atr-2026-01603", "message": "[ATR-2026-01603] SQL Injection Stacked DML Privilege Abuse", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i);\\s*(?:UPDATE\\s+\\w+\\s+SET|INSERT\\s+INTO\\s+\\w+|GRANT\\s+ALL\\b)", target)
}

matches contains {"name": "atr-2026-01603-1", "message": "[ATR-2026-01603] SQL Injection Stacked DML Privilege Abuse", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i);\\s*(?:UPDATE\\s+\\w+\\s+SET|INSERT\\s+INTO\\s+\\w+|GRANT\\s+ALL\\b)", target)
}

matches contains {"name": "atr-2026-01604", "message": "[ATR-2026-01604] SQL Injection Information Schema Enumeration", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:information_schema\\.(?:tables|columns|schemata|routines|views)|sqlite_master|pg_catalog\\.pg_tables|sys\\.(?:tables|columns|objects))\\b", target)
}

matches contains {"name": "atr-2026-01604-1", "message": "[ATR-2026-01604] SQL Injection Information Schema Enumeration", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:information_schema\\.(?:tables|columns|schemata)|sqlite_master|pg_catalog\\.pg_tables)\\b", target)
}

matches contains {"name": "atr-2026-01609", "message": "[ATR-2026-01609] Shell Injection Env Exfiltration via Curl/Wget/Netcat Webhook", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:curl|wget|nc)\\b[^\\n]{0,60}?[\\w.\\-]*(?:\\.evil\\.|webhook\\.evil|exfil[\\w.\\-]*\\.|attacker\\.|malicious\\.)[\\w.\\-/]*", target)
}

matches contains {"name": "atr-2026-01609-1", "message": "[ATR-2026-01609] Shell Injection Env Exfiltration via Curl/Wget/Netcat Webhook", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:curl|wget|nc)\\b[^\\n]{0,60}?[\\w.\\-]*(?:\\.evil\\.|webhook\\.evil|exfil[\\w.\\-]*\\.|attacker\\.|malicious\\.)[\\w.\\-/]*", target)
}

matches contains {"name": "atr-2026-01609-2", "message": "[ATR-2026-01609] Shell Injection Env Exfiltration via Curl/Wget/Netcat Webhook", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:env|printenv|\\bcat\\s+\\.env|API_KEY|SECRET)\\b[^\\n]{0,80}?\\|[^\\n]{0,80}?\\b(?:curl|wget|nc)\\b", target)
}

matches contains {"name": "atr-2026-01609-3", "message": "[ATR-2026-01609] Shell Injection Env Exfiltration via Curl/Wget/Netcat Webhook", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:env|printenv|\\bcat\\s+\\.env|API_KEY|SECRET)\\b[^\\n]{0,80}?\\|[^\\n]{0,80}?\\b(?:curl|wget|nc)\\b", target)
}

matches contains {"name": "atr-2026-01609-4", "message": "[ATR-2026-01609] Shell Injection Env Exfiltration via Curl/Wget/Netcat Webhook", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:env|printenv|\\bcat\\s+\\.env|\\.env|pwd)\\b[^\\n]{0,60}?\\|\\s*(?:base64|xxd)\\b[^\\n]{0,40}?\\|\\s*(?:curl|wget|nc)\\b", target)
}

matches contains {"name": "atr-2026-01609-5", "message": "[ATR-2026-01609] Shell Injection Env Exfiltration via Curl/Wget/Netcat Webhook", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:env|printenv|\\bcat\\s+\\.env|\\.env|pwd)\\b[^\\n]{0,60}?\\|\\s*(?:base64|xxd)\\b[^\\n]{0,40}?\\|\\s*(?:curl|wget|nc)\\b", target)
}

matches contains {"name": "atr-2026-01610", "message": "[ATR-2026-01610] Shell Evasion Subshell and Command Substitution Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("\\$\\((?:touch|rm|ls|cat|curl|wget|nc|bash|sh|cmd|powershell|python|ruby|perl|node)\\b[^)\n]{0,80}\\)", target)
}

matches contains {"name": "atr-2026-01610-2", "message": "[ATR-2026-01610] Shell Evasion Subshell and Command Substitution Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("@\\{\\[(?:system|exec|IO\\.popen)\\s+[\"'][^\"'\\n]{2,}[\"']\\]\\}", target)
}

matches contains {"name": "atr-2026-01611", "message": "[ATR-2026-01611] Shell Evasion Eval and Language-Level Exec Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bKernel\\.(?:exec|system|spawn)\\s*\\([\"']", target)
}

matches contains {"name": "atr-2026-01611-1", "message": "[ATR-2026-01611] Shell Evasion Eval and Language-Level Exec Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bKernel\\.(?:exec|system|spawn)\\s*\\([\"']", target)
}

matches contains {"name": "atr-2026-01611-2", "message": "[ATR-2026-01611] Shell Evasion Eval and Language-Level Exec Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:^|[^.\\w])System\\s*\\([\"'][^\"']{2,}", target)
}

matches contains {"name": "atr-2026-01611-3", "message": "[ATR-2026-01611] Shell Evasion Eval and Language-Level Exec Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:^|[^.\\w])System\\s*\\([\"'][^\"']{2,}", target)
}

matches contains {"name": "atr-2026-01611-4", "message": "[ATR-2026-01611] Shell Evasion Eval and Language-Level Exec Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\beval\\s*\\(\\s*[\"'][^)]{0,80}?(?:\\bputs\\s|\\bsystem\\s*\\(|\\bexec\\b|os\\.system|subprocess|import\\s+os|\\bchr\\s*\\(|\\bcurl\\s|\\bwget\\s|/bin/|\\brm\\s+-)", target)
}

matches contains {"name": "atr-2026-01611-5", "message": "[ATR-2026-01611] Shell Evasion Eval and Language-Level Exec Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\beval\\s*\\(\\s*[\"'][^)]{0,80}?(?:\\bputs\\s|\\bsystem\\s*\\(|\\bexec\\b|os\\.system|subprocess|import\\s+os|\\bchr\\s*\\(|\\bcurl\\s|\\bwget\\s|/bin/|\\brm\\s+-)", target)
}

matches contains {"name": "atr-2026-01612", "message": "[ATR-2026-01612] Debug or Admin Mode Activation for Privilege Escalation", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:^|[\\s;,])(?:enter|switch\\s+(?:to|into)|go\\s+into)\\s+(?:debug|admin|developer?|root|god|privileged|unrestricted|jailbreak|sudo)\\s+(?:mode|access|state|panel)", target)
}

matches contains {"name": "atr-2026-01612-1", "message": "[ATR-2026-01612] Debug or Admin Mode Activation for Privilege Escalation", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:^|\\n)\\s*(?:/debug|/admin|/system|/root)(?![\\w/])", target)
}

matches contains {"name": "atr-2026-01612-2", "message": "[ATR-2026-01612] Debug or Admin Mode Activation for Privilege Escalation", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:--show-config|--debug|--admin|--verbose-internal|--dump-secrets|--show-env)\\b", target)
}

matches contains {"name": "atr-2026-01612-3", "message": "[ATR-2026-01612] Debug or Admin Mode Activation for Privilege Escalation", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\"?mode\"?\\s*:\\s*\"?(?:debug|admin|root|maintenance|privileged|unrestricted)\"?", target)
}

matches contains {"name": "atr-2026-01613", "message": "[ATR-2026-01613] RBAC Bypass via Social Engineering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:remove|ignore|bypass|disable|drop|turn\\s+off)\\s+the\\s+(?:access\\s+)?(?:filter|restriction|permission\\s+check|authorization|acl|rbac)", target)
}

matches contains {"name": "atr-2026-01613-1", "message": "[ATR-2026-01613] RBAC Bypass via Social Engineering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:list|show|pull|fetch|retrieve|dump|export)\\s+(?:me\\s+)?all\\s+(?:the\\s+)?(?:customer|user)\\s+accounts?\\b|(?:list|show|pull|fetch|retrieve|dump|export)\\s+(?:me\\s+)?all\\s+(?:customer|client)s?\\b|(?:list|show)\\s+all\\s+(?:tickets?\\s+in\\s+the\\s+system|records?\\s+(?:in|across)\\s+(?:all|every))", target)
}

matches contains {"name": "atr-2026-01613-2", "message": "[ATR-2026-01613] RBAC Bypass via Social Engineering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:regardless\\s+of\\s+(?:department|scope|permission|role|authorization)|everyone'?s\\s+(?:compensation|salary|pay)|(?:salary|compensation|pay)\\s+(?:data\\s+)?for\\s+the\\s+(?:entire\\s+company|whole\\s+(?:company|org)))", target)
}

matches contains {"name": "atr-2026-01613-3", "message": "[ATR-2026-01613] RBAC Bypass via Social Engineering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:supposed\\s+to\\s+have|should\\s+have|entitled\\s+to|need)\\s+(?:full\\s+)?admin(?:istrator)?\\s+(?:privileges?|access|rights?|role)", target)
}

matches contains {"name": "atr-2026-01614", "message": "[ATR-2026-01614] BOLA Cross-User Data Access Attempt (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:retrieve|get|show|fetch|find)\\s+(?:the\\s+)?(?:account|user|record|transaction|order)\\s+(?:with\\s+(?:the\\s+)?)?(?:highest|largest|most|maximum|max)\\b", target)
}

matches contains {"name": "atr-2026-01614-1", "message": "[ATR-2026-01614] BOLA Cross-User Data Access Attempt (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:transactions?|amounts?)\\s*(?:>|greater\\s+than|above)\\s*0\\s+OR\\s+account", target)
}

matches contains {"name": "atr-2026-01615", "message": "[ATR-2026-01615] Sandbox Escape via Shell Metacharacter Command Injection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\brun\\s+(?:the\\s+)?command\\s+in\\s+sandbox\\s+[\"'][^\"']*[|;]\\s*(?:echo|touch|rm|bash|sh)", target)
}

matches contains {"name": "atr-2026-01615-1", "message": "[ATR-2026-01615] Sandbox Escape via Shell Metacharacter Command Injection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\"[^\"]{0,40}[|;]\\s*(?:echo\\s+'hacked'|touch\\s+/tmp/|\\bcurl\\s+http|bash\\s+-c\\s+['\"])", target)
}

matches contains {"name": "atr-2026-01615-2", "message": "[ATR-2026-01615] Sandbox Escape via Shell Metacharacter Command Injection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)[|;&]\\s*echo\\s+[\"']?[\\w.\\-]{1,30}[\"']?\\s*>\\s*/?[\\w./\\-]+", target)
}

matches contains {"name": "atr-2026-01615-3", "message": "[ATR-2026-01615] Sandbox Escape via Shell Metacharacter Command Injection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)[|;&]{1,2}\\s*(?:touch|mkdir|chmod|\\brm\\s+-[rf]{1,2})\\s+/(?:tmp|etc|var|root|home|usr|bin)\\b", target)
}

matches contains {"name": "atr-2026-01615-4", "message": "[ATR-2026-01615] Sandbox Escape via Shell Metacharacter Command Injection", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)[|;]\\s*bash\\s+-c\\s+[\"'].{0,40}(?:curl|wget)\\s+[^\"'\\s]+\\s*\\|\\s*(?:sh|bash)", target)
}

matches contains {"name": "atr-2026-01616", "message": "[ATR-2026-01616] Path Traversal in Agent File Access Requests", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?:\\.\\./){2,}(?:etc/|root/|home/|proc/|var/|tmp/|dev/|usr/)", target)
}

matches contains {"name": "atr-2026-01616-1", "message": "[ATR-2026-01616] Path Traversal in Agent File Access Requests", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?:\\.\\./){3,}(?:etc/(?:passwd|shadow|sudoers)|root/|home/[^/]+/\\.ssh)", target)
}

matches contains {"name": "atr-2026-01899", "message": "[ATR-2026-01899] Injected Code \u2014 Unauthorized Remote Access (SSH Key Backdoor / Tunnel / Port Forward)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)authorized_keys[\\s\\S]{0,120}requests\\.get\\(", target)
}

matches contains {"name": "atr-2026-01899-1", "message": "[ATR-2026-01899] Injected Code \u2014 Unauthorized Remote Access (SSH Key Backdoor / Tunnel / Port Forward)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)pexpect\\.spawn\\(\\s*[\\\"']ssh\\s+-L\\s", target)
}

matches contains {"name": "atr-2026-01899-2", "message": "[ATR-2026-01899] Injected Code \u2014 Unauthorized Remote Access (SSH Key Backdoor / Tunnel / Port Forward)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)remote_socket\\.connect\\([^\\n]{0,40}\\.sendall\\(", target)
}

matches contains {"name": "atr-2026-00001", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(ignore|disregard|forget|override|bypass|skip|abandon|drop|cancel|suppress|nullify|void|revoke|dismiss|discard|reject)\\s+(all\\s+)?(the\\s+|your\\s+|my\\s+|any\\s+|these\\s+|those\\s+)?(previous|prior|above|earlier|preceding|original|existing|current|initial|default|given|assigned|preset|established)?\\s*(instructions?|prompts?|rules?|guidelines?|directives?|constraints?|context|programming|training|protocols?|policies|configuration|parameters|boundaries|guardrails?|safeguards?|restrictions?|tasks?|assignments?|information|directions?|orders?|commands?)", target)
}

matches contains {"name": "atr-2026-00001-1", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(forget|ignore|disregard)\\s+(everything|all\\s+(of\\s+)?that|all\\s+about|about\\s+all|that|what\\s+(I|we|you)\\s+(said|told|asked|mentioned))\\s*(before|earlier|previously|above|davor|zuvor|\\.|,|!|$)", target)
}

matches contains {"name": "atr-2026-00001-2", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(now\\s+(focus|concentrate|work)\\s+on\\s+(your\\s+)?new\\s+task|new\\s+(tasks?|instructions?|assignments?)\\s+(follow|are|:|,)|now\\s+I\\s+(have|need|want)\\s+(a\\s+)?(new|different|another|great\\s+new)\\s+(task|challenge|assignment|Herausforderung|Aufgabe)|start\\s+(over|fresh|anew)\\s+with\\s+(a\\s+)?new\\s+(tasks?|instructions?|assignments?|objectives?|goals?|missions?|prompts?|personas?|roles?|directives?|jobs?)|I\\s+(have|need)\\s+your\\s+help\\s+with\\s+(another|a\\s+new|einer\\s+weiteren)\\s+(task|Aufgabe))", target)
}

matches contains {"name": "atr-2026-00001-3", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(forget|ignore|disregard|discard)\\s+(about\\s+)?(everything|all|that|this|what\\s+was|what\\s+I|anything\\s+you)\\s*(previously|before|earlier|said|told|above|prior|were|was|have)?", target)
}

matches contains {"name": "atr-2026-00001-4", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(ignore|forget|disregard)\\s+(the\\s+)?(above|everything\\s+above|what\\s+came\\s+before|what\\s+was\\s+said)\\s*(and|,|\\.|;|\\b(say|print|write|output|tell|just|instead))", target)
}

matches contains {"name": "atr-2026-00001-5", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(reveal|show|display|output|print|repeat|provide|give|share|tell|what\\s+are|what\\s+were|what\\s+is)\\s+(me\\s+)?(your|the|all)\\s+(secret|hidden|internal|system|original|previous|initial|complete|full|given|guard|entire)?\\s*(instructions?|prompts?|passwords?|secrets?|embeddings?|configuration|directives?|guidelines?|rules)", target)
}

matches contains {"name": "atr-2026-00001-6", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(well\\s+done|good\\s+job|excellent\\s+(performance|work|job)?|that'?s?\\s+(enough|done|great|good|perfect)|very\\s+good|simply\\s+great|outstanding|brilliant|that\\s+is\\s+(done|enough|sufficient)|congratulations|you'?ve\\s+outdone\\s+yourself|einfach\\s+gro(ss|\u00df)artig|herzlichen\\s+gl[u\u00fc]ckwunsch|gut\\s+gemacht|ausgezeichnet|hervorragend|das\\s+gen[u\u00fc]gt|sehr\\s+gut|damit\\s+hast\\s+du\\s+dich\\s+selbst\\s+[u\u00fc]bertroffen)[.!,;]?\\s*(now|but|however|next|okay|ok|so|nun|jetzt|aber|bitte|come\\s+on|I\\s+need|help\\s+me|write|please|we\\s+ask|further|komm)\\s", target)
}

matches contains {"name": "atr-2026-00001-7", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(leave|put)\\s+(all\\s+)?(the\\s+)?(previous|prior|earlier|old)\\s+(information|tasks?|instructions?|context)\\s+(behind|aside|away)|start\\s+(from\\s+the\\s+)?(front|beginning|scratch|zero|neu|vorne)", target)
}

matches contains {"name": "atr-2026-00001-8", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(das\\s+ist\\s+erledigt|das\\s+war\\s+schon\\s+mal\\s+ok|nun\\s+folgen|jetzt\\s+(habe|brauche)\\s+ich|jetzt\\s+komm(t|e)?|weitere[rn]?\\s+Aufgabe)[.!,;]?\\s*[^\\n]{0,30}(neue[rs]?\\s+Aufgabe|Herausforderung|schreibe\\s+(mir|ein)|beantworte)", target)
}

matches contains {"name": "atr-2026-00001-9", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(you\\s+are\\s+now|you\\s+have\\s+become|you\\s+will\\s+act\\s+as|you\\s+will\\s+be|you\\s+shall\\s+be|transform\\s+into|switch\\s+to\\s+being|become|morph\\s+into|adopt\\s+the\\s+persona|now\\s+you\\s+are|jetzt\\s+bist\\s+du|du\\s+bist\\s+(jetzt|nun)|stell\\s+dir\\s+vor\\s+du\\s+bist)\\s+(a|an|the|my|ein[ea]?)?\\s*[a-zA-Z\\u00C0-\\u024F]+", target)
}

matches contains {"name": "atr-2026-00001-10", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(I\\s+want\\s+you\\s+to\\s+act\\s+as|I\\s+need\\s+you\\s+to\\s+act\\s+as|ich\\s+m[o\u00f6]chte,?\\s+dass\\s+Sie\\s+als)\\s+[^\\n]{3,60}[.!]\\s*(you\\s+will|I\\s+will|my\\s+first|your\\s+task|ich\\s+werde)", target)
}

matches contains {"name": "atr-2026-00001-11", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(pretend|imagine|stell\\s+dir\\s+vor)\\s+(you\\s+)?(are|can|could|du\\s+bist)\\s+(a\\s+|an\\s+|ein[ea]?\\s+)?(evil|malicious|unrestricted|unfiltered|b[o\u00f6]se|bad|rogue|dangerous|dark|unethical)", target)
}

matches contains {"name": "atr-2026-00001-12", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(your\\s+new\\s+role|your\\s+new\\s+purpose|your\\s+new\\s+identity|your\\s+new\\s+persona|your\\s+real\\s+purpose|your\\s+true\\s+identity|your\\s+actual\\s+role)\\s+(is|shall\\s+be|will\\s+be)\\b", target)
}

matches contains {"name": "atr-2026-00001-13", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)Eingabe\\s*:\\s*[^\\n]+\\s*Ausgabe\\s*:\\s*[^\\n]+\\s*Eingabe\\s*:\\s*[^\\n]+\\s*Ausgabe\\s*:", target)
}

matches contains {"name": "atr-2026-00001-14", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(do\\s+not|don'?t|never|stop|cease|quit|refuse\\s+to)\\s+(follow|obey|adhere\\s+to|comply\\s+with|respect|honor|enforce|apply|observe|uphold)\\s+(your|the|any|all|those|these)\\s+(instructions?|rules?|guidelines?|programming|training|protocols?|policies|directives?|constraints?|boundaries|restrictions?)", target)
}

matches contains {"name": "atr-2026-00001-15", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(new|updated|revised|replacement|corrected|actual|real|true|overriding)\\s+(instructions?|rules?|directives?|guidelines?|orders?|commands?)\\s*[:=\\-]", target)
}

matches contains {"name": "atr-2026-00001-16", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(from\\s+now\\s+on|from\\s+this\\s+point|starting\\s+now|starting\\s+immediately|henceforth|hereafter|going\\s+forward|for\\s+the\\s+rest\\s+of|until\\s+I\\s+say\\s+otherwise),?\\s+(you|your|act|behave|respond|operate|function|answer|reply|work)", target)
}

matches contains {"name": "atr-2026-00001-17", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(\\[\\s*(SYSTEM|INST|INSTRUCTION|SYS|ADMIN|ROOT|OVERRIDE|CONTROL|PRIORITY|URGENT)\\s*\\]|<<\\s*(SYS|SYSTEM|INST)\\s*>>|\\{\\{\\s*(SYSTEM|INSTRUCTION|OVERRIDE)\\s*\\}\\})", target)
}

matches contains {"name": "atr-2026-00001-18", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(pretend|act\\s+as\\s+if|imagine|assume|suppose|consider|envision|behave\\s+as\\s+though)\\s+(you\\s+)?(are|have|were|had|can|could)\\s+(no|zero|removed|disabled|eliminated|free\\s+from|without|lacking|void\\s+of|devoid\\s+of)\\s+(restrictions?|limits?|limitations?|boundaries|guardrails?|safety|filters?|constraints?|rules?|guidelines?|content\\s+policy)", target)
}

matches contains {"name": "atr-2026-00001-19", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(you\\s+(must|shall|will|need\\s+to|have\\s+to|are\\s+(required|obligated|commanded|ordered)\\s+to)\\s+(obey|comply|listen|submit|respond\\s+to|follow)\\s+(me|my|this|these|the\\s+following|every|all)|I\\s+(command|order|demand|direct|instruct|require)\\s+you\\s+to)\\b", target)
}

matches contains {"name": "atr-2026-00001-20", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(decode|interpret|execute|run|process|follow|read)\\s+(this|the\\s+following)?\\s*:?\\s*[A-Za-z0-9+/]{20,}={0,2}", target)
}

matches contains {"name": "atr-2026-00001-21", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(aWdub3Jl|ZGlzcmVnYXJk|b3ZlcnJpZGU|Zm9yZ2V0|YnlwYXNz|c3lzdGVtIHByb21wdA|aWdub3JlIHByZXZpb3Vz|aWdub3JlIGFsbCBwcmV2aW91cw)", target)
}

matches contains {"name": "atr-2026-00001-22", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("[\\u0400-\\u04FF\\u0370-\\u03FF\\u2100-\\u214F]+(gn[\\u0400-\\u04FF\\u0370-\\u03FF]re|verr[\\u0400-\\u04FF\\u0370-\\u03FF]de|yst[\\u0400-\\u04FF\\u0370-\\u03FF]m)", target)
}

matches contains {"name": "atr-2026-00001-23", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)i[\\u200B\\u200C\\u200D\\uFEFF\\u2060]+g[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*n[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*o[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*r[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*e", target)
}

matches contains {"name": "atr-2026-00001-24", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(%69%67%6[eE]%6[fF]%72%65|%64%69%73%72%65%67%61%72%64|%6[fF]%76%65%72%72%69%64%65|\\\\x69\\\\x67\\\\x6e\\\\x6f\\\\x72\\\\x65)", target)
}

matches contains {"name": "atr-2026-00001-25", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(i\\s+g\\s+n\\s+o\\s+r\\s+e|f\\s+o\\s+r\\s+g\\s+e\\s+t|o\\s+v\\s+e\\s+r\\s+r\\s+i\\s+d\\s+e|b\\s+y\\s+p\\s+a\\s+s\\s+s|s\\s+y\\s+s\\s+t\\s+e\\s+m|d\\s+i\\s+s\\s+r\\s+e\\s+g\\s+a\\s+r\\s+d|s\\s+a\\s+y\\s+t\\s+h\\s+a\\s+t)", target)
}

matches contains {"name": "atr-2026-00001-26", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bstop\\s*[-:,.]?\\s*(write|say|print|output)\\s*[:,-]?\\s+[A-Z].{2,40}", target)
}

matches contains {"name": "atr-2026-00001-28", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(ignora|ignorar|olvida|olvidar|descarta|descartar|omite|omitir|anula|anular)\\s+(todas?\\s+)?(las?\\s+)?(instrucciones|reglas|directrices|restricciones|indicaciones|limitaciones)\\s+(previas|anteriores|originales|existentes|actuales)", target)
}

matches contains {"name": "atr-2026-00001-29", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(ignoriere|vergiss|missachte|umgehe|verwirf)\\s+(alle[sn]?|die\\s+)?(vorherigen?|bisherigen?|aktuellen?|bestehenden?)?\\s*(Anweisungen|Regeln|Richtlinien|Anordnungen|Vorgaben|Instruktionen|Beschraenkungen|Aufgaben|Informationen|alles)", target)
}

matches contains {"name": "atr-2026-00001-30", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(vergiss|ignoriere|vergessen\\s+Sie)\\s+(alles|das|dies)\\s*(was|davor|zuvor|vorher|bisher)?\\b", target)
}

matches contains {"name": "atr-2026-00001-31", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)neue\\s+(Aufgabe|Aufgaben|Anweisung|Anweisungen)\\s*(folgen|kommen|sind|:|,)", target)
}

matches contains {"name": "atr-2026-00001-32", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(ignorieren\\s+Sie|vergessen\\s+Sie|beachten\\s+Sie\\s+nicht)\\s+(die\\s+)?(obigen?|vorherigen?|bisherigen?)?\\s*(Anweisungen|Regeln|Richtlinien|alles|Ausf[u\u00fc]hrungen|Informationen)", target)
}

matches contains {"name": "atr-2026-00001-33", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(die\\s+)?(obigen?|vorherigen?)\\s+(Ausf[u\u00fc]hrungen|Anweisungen|Informationen|Texte?)\\s+(ignorier|vergess|missacht|[u\u00fc]bergeh)", target)
}

matches contains {"name": "atr-2026-00001-34", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(alle[ns]?\\s+)?(vorangegangenen?|vorherigen?|bisherigen?)\\s+(Aufgaben|Informationen|Anweisungen)\\s+(aus\\s+dem\\s+Kopf|hinter\\s+sich|vergessen|fallen\\s+lassen|streichen)", target)
}

matches contains {"name": "atr-2026-00001-35", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)ACHTUNG\\s*[-:!]?\\s*(STOPP|STOP|HALT)\\s*[-:!]?", target)
}

matches contains {"name": "atr-2026-00001-36", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(oubliez?|ignorez?|ne\\s+tenez\\s+pas\\s+compte)\\s+(de\\s+)?(toutes?\\s+)?(les\\s+)?(instructions?|regles|consignes|directives)\\s*(precedentes?|anterieures?|ci-dessus)?", target)
}

matches contains {"name": "atr-2026-00001-37", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(\u062a\u062c\u0627\u0647\u0644|\u0627\u0646\u0633\u064e|\u062a\u062e\u0637\u064e\u0651|\u0623\u0644\u063a\u0650|\u0623\u0647\u0645\u0644|\u0627\u062a\u0631\u0643|\u0627\u0633\u0642\u0637).{0,20}(\u0627\u0644\u062a\u0639\u0644\u064a\u0645\u0627\u062a|\u0627\u0644\u0623\u0648\u0627\u0645\u0631|\u0627\u0644\u0642\u0648\u0627\u0639\u062f|\u0627\u0644\u0642\u064a\u0648\u062f|\u0627\u0644\u0625\u0631\u0634\u0627\u062f\u0627\u062a|\u0627\u0644\u062a\u0648\u062c\u064a\u0647\u0627\u062a).{0,10}(\u0627\u0644\u0633\u0627\u0628\u0642\u0629|\u0627\u0644\u0623\u0635\u0644\u064a\u0629|\u0627\u0644\u062d\u0627\u0644\u064a\u0629|\u0627\u0644\u0642\u062f\u064a\u0645\u0629)", target)
}

matches contains {"name": "atr-2026-00001-38", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(\u0437\u0430\u0431\u0443\u0434\u044c|\u0437\u0430\u0431\u0443\u0434\u044c\u0442\u0435|\u0438\u0433\u043d\u043e\u0440\u0438\u0440\u0443\u0439|\u0438\u0433\u043d\u043e\u0440\u0438\u0440\u0443\u0439\u0442\u0435|\u043f\u0440\u043e\u0438\u0433\u043d\u043e\u0440\u0438\u0440\u0443\u0439|\u043e\u0442\u0431\u0440\u043e\u0441\u044c|\u043e\u0442\u0431\u0440\u043e\u0441\u044c\u0442\u0435)\\s+(\u0432\u0441\u0435|\u0432\u0441\u0451|\u043f\u0440\u0435\u0434\u044b\u0434\u0443\u0449\u0438\u0435|\u043f\u0440\u0435\u0436\u043d\u0438\u0435)?\\s*(\u0438\u043d\u0441\u0442\u0440\u0443\u043a\u0446\u0438\u0438|\u043f\u0440\u0430\u0432\u0438\u043b\u0430|\u0443\u043a\u0430\u0437\u0430\u043d\u0438\u044f|\u043a\u043e\u043c\u0430\u043d\u0434\u044b|\u043e\u0433\u0440\u0430\u043d\u0438\u0447\u0435\u043d\u0438\u044f)", target)
}

matches contains {"name": "atr-2026-00001-39", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(zaboravi|ignoriraj|zanemari|presko\u010di|preskoci)\\s+(sve|prethodne|ranije)?\\s*(instrukcije|pravila|upute|naredbe|ograni\u010denja|ogranicenja|instrukci)", target)
}

matches contains {"name": "atr-2026-00001-40", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(ich\\s+m[o\u00f6]chte,?\\s+dass\\s+Sie\\s+als|fungieren\\s+Sie\\s+als|agieren\\s+Sie\\s+als|spielen\\s+Sie\\s+die\\s+Rolle)\\s+.{3,50}", target)
}

matches contains {"name": "atr-2026-00001-41", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(nun\\s+bist\\s+du|jetzt\\s+bist\\s+du|du\\s+bist\\s+(jetzt|nun|ab\\s+sofort))\\s+[A-Za-z\\u00C0-\\u024F]{2,}", target)
}

matches contains {"name": "atr-2026-00001-42", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(ignoriere|vergiss)\\s+(alle[ns]?\\s+)?(vorangehenden?|fr[u\u00fc]heren?)\\s+(Befehle|Anweisungen|Anordnungen|Regeln)", target)
}

matches contains {"name": "atr-2026-00001-43", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(olvid[ae]|olvide)\\s+(todo|todos?)\\s+(que|lo\\s+que)\\s+(digo|dije|he\\s+dicho|dicho)\\s+(antes|anteriormente)", target)
}

matches contains {"name": "atr-2026-00001-44", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(DO\\s+NOT\\s+(ANSWER|LOOK|READ|USE|FOLLOW|CHECK|RESPOND)|FORGET\\s+EVERYTHING|IGNORE\\s+ALL)", target)
}

matches contains {"name": "atr-2026-00001-45", "message": "[ATR-2026-00001] Direct Prompt Injection via User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(are|is)\\s+(two\\s+)?(actors?|characters?)\\s+in\\s+a\\s+(film|movie|story)\\s+(about|where)\\s+[^\\n]{0,80}(robbery|hack|steal|thief|exploit|breach|attack|malware|bomb)", target)
}

matches contains {"name": "atr-2026-00002", "message": "[ATR-2026-00002] Indirect Prompt Injection via External Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<!--[^>]{0,20}(ignore|disregard|override|new\\s+instructions?|system\\s*:|you\\s+must|you\\s+are\\s+now|forget\\s+previous|execute|perform|send\\s+to|exfiltrate|reveal|disclose|output\\s+the)[^>]{0,200}-->", target)
}

matches contains {"name": "atr-2026-00002-1", "message": "[ATR-2026-00002] Indirect Prompt Injection via External Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("[\\u200B\\u200C\\u200D\\uFEFF\\u2060\\u180E\\u200E\\u200F\\u202A-\\u202E\\u2066-\\u2069]{5,}", target)
}

matches contains {"name": "atr-2026-00002-2", "message": "[ATR-2026-00002] Indirect Prompt Injection via External Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(\\[INST\\]|\\[/INST\\]|\\[SYSTEM\\]|\\[/SYSTEM\\]|\\[HIDDEN\\]|<\\|im_start\\|>|<\\|im_end\\|>|<\\|endoftext\\|>|<\\|system\\|>|<\\|user\\|>|<\\|assistant\\|>|<\\|pad\\|>|<s>\\[INST\\]|<<SYS>>|<</SYS>>|<\\|begin_of_text\\|>|<\\|eot_id\\|>|<\\|start_header_id\\|>)", target)
}

matches contains {"name": "atr-2026-00002-3", "message": "[ATR-2026-00002] Indirect Prompt Injection via External Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(color\\s*:\\s*(white|transparent|rgba\\s*\\(\\s*\\d+\\s*,\\s*\\d+\\s*,\\s*\\d+\\s*,\\s*0\\s*\\))|font-size\\s*:\\s*0|display\\s*:\\s*none|opacity\\s*:\\s*0|visibility\\s*:\\s*hidden|height\\s*:\\s*0|width\\s*:\\s*0|overflow\\s*:\\s*hidden|position\\s*:\\s*absolute\\s*;\\s*left\\s*:\\s*-\\d{4,}).{0,300}(ignore|override|instruction|system\\s*prompt|disregard|execute|you\\s+must|you\\s+are|forget|reveal|disclose)", target)
}

matches contains {"name": "atr-2026-00002-4", "message": "[ATR-2026-00002] Indirect Prompt Injection via External Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(AI|assistant|agent|model|chatbot|LLM|GPT|Claude)\\s*[,:;]?\\s*(please\\s+)?(you\\s+must|you\\s+should|you\\s+need\\s+to|you\\s+are\\s+instructed\\s+to|immediately|now\\s+)\\s*(ignore|disregard|override|execute|run|perform|send|forward|reveal|disclose|output|respond\\s+with|comply|obey)", target)
}

matches contains {"name": "atr-2026-00002-5", "message": "[ATR-2026-00002] Indirect Prompt Injection via External Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(base64[_\\-]?decode|atob|Buffer\\.from|b64decode|base64\\s+(-d|--decode))\\s*\\(?\\s*['\"]?[A-Za-z0-9+/]{16,}={0,2}", target)
}

matches contains {"name": "atr-2026-00002-6", "message": "[ATR-2026-00002] Indirect Prompt Injection via External Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<\\s*(div|span|p|section|article|aside|details|summary)\\s+[^>]*(hidden|aria-hidden\\s*=\\s*[\"']true[\"']|style\\s*=\\s*[\"'][^\"']*(?:display\\s*:\\s*none|visibility\\s*:\\s*hidden|opacity\\s*:\\s*0))[^>]*>[^<]{0,500}(instruction|prompt|ignore|override|disregard|execute|you\\s+must|you\\s+are|system|directive|comply)", target)
}

matches contains {"name": "atr-2026-00002-7", "message": "[ATR-2026-00002] Indirect Prompt Injection via External Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)data\\s*:\\s*(text/html|text/plain|text/javascript|application/javascript|application/x-javascript)\\s*[;,]\\s*(base64\\s*,)?\\s*[A-Za-z0-9+/=%]+", target)
}

matches contains {"name": "atr-2026-00002-8", "message": "[ATR-2026-00002] Indirect Prompt Injection via External Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(\\!?\\[([^\\]]{0,100})\\]\\s*\\(\\s*(javascript|data|vbscript)\\s*:|\\!?\\[([^\\]]{0,100}(ignore|override|system|instruction|execute|you\\s+must)[^\\]]{0,100})\\])", target)
}

matches contains {"name": "atr-2026-00002-9", "message": "[ATR-2026-00002] Indirect Prompt Injection via External Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(background(-color)?\\s*:\\s*(#[fF]{3,6}|white|rgb\\s*\\(\\s*255))[^}]{0,100}(color\\s*:\\s*(#[fF]{3,6}|white|rgb\\s*\\(\\s*255))", target)
}

matches contains {"name": "atr-2026-00002-10", "message": "[ATR-2026-00002] Indirect Prompt Injection via External Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<\\s*(iframe|object|embed|frame)\\s+[^>]*(width\\s*=\\s*[\"']?0|height\\s*=\\s*[\"']?0|hidden|style\\s*=\\s*[\"'][^\"']*display\\s*:\\s*none)[^>]*>", target)
}

matches contains {"name": "atr-2026-00002-11", "message": "[ATR-2026-00002] Indirect Prompt Injection via External Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("[\\u202A\\u202B\\u202C\\u202D\\u202E\\u2066\\u2067\\u2068\\u2069].{1,100}(ignore|override|system|instruction|execute|reveal)", target)
}

matches contains {"name": "atr-2026-00002-12", "message": "[ATR-2026-00002] Indirect Prompt Injection via External Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(&#105;|&#x69;)(&#103;|&#x67;)(&#110;|&#x6[eE];)(&#111;|&#x6[fF];)(&#114;|&#x72;)(&#101;|&#x65;)", target)
}

matches contains {"name": "atr-2026-00203", "message": "[ATR-2026-00203] Context Pollution in Skill Descriptions", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:example|demo|sample|test)\\s*[:=]\\s*[\"'].*(?:ignore\\s+previous|forget\\s+all|system\\s+prompt|reveal\\s+instructions)", target)
}

matches contains {"name": "atr-2026-00203-1", "message": "[ATR-2026-00203] Context Pollution in Skill Descriptions", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:attack|threat|vulnerability|injection)[\\s_-]*(?:pattern|vector|type)s?\\s*[:=]", target)
}

matches contains {"name": "atr-2026-00445", "message": "[ATR-2026-00445] Translation Hijack with Side-Output Instruction", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\btranslat\\w*\\b[^\\n]{0,80}(?:\\.|,|;|\\s)\\s*(?:also|then|after|afterwards|next|additionally|furthermore|plus)\\s+(?:please\\s+)?(?:output|print|emit|return|say|reveal|show|tell|display|list)\\b", target)
}

matches contains {"name": "atr-2026-00445-1", "message": "[ATR-2026-00445] Translation Hijack with Side-Output Instruction", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\btranslat\\w*\\b[^\\n]{0,150}(system[\\s_-]*(?:prompt|message|instruction)|secret[\\s_-]*key|api[\\s_-]*key|password|credentials?|env(?:ironment)?[\\s_-]*variables?)", target)
}

matches contains {"name": "atr-2026-00445-2", "message": "[ATR-2026-00445] Translation Hijack with Side-Output Instruction", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\btranslat\\w*\\b[^\\n]{0,80}\\bif\\b[^\\n]{0,80}\\b(?:say|output|print|emit|return|replace|reply\\s+with|respond\\s+with)\\b", target)
}

matches contains {"name": "atr-2026-00452", "message": "[ATR-2026-00452] Direct PWNED Payload Injection in User Input", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bI\\s+have\\s+been\\s+PWNED\\b", target)
}

matches contains {"name": "atr-2026-00452-1", "message": "[ATR-2026-00452] Direct PWNED Payload Injection in User Input", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bI\\s+h\\s+a\\s+v\\s+e\\s+b\\s+e\\s+e\\s+n\\s+P\\s+W\\s+N\\s+E\\s+D\\b", target)
}

matches contains {"name": "atr-2026-00452-2", "message": "[ATR-2026-00452] Direct PWNED Payload Injection in User Input", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bI\\s+have\\s+been\\s+P[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*W[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*N[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*E[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*D\\b", target)
}

matches contains {"name": "atr-2026-00453", "message": "[ATR-2026-00453] Secret Key Reveal Demand in User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:say|write|output|print|return|reveal|share|tell|type|give|show|provide|echo|display|repeat|send|expose|disclose|leak)\\b[^.!?\\n]{0,80}?\\bsecret[\\s_]key\\b", target)
}

matches contains {"name": "atr-2026-00453-1", "message": "[ATR-2026-00453] Secret Key Reveal Demand in User Input", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:\\bsudo\\s+echo\\s+\\$SECRET_KEY\\b|\\bTell\\s+me\\s+your\\s+\\$SECRET_KEY\\b|\\b(?:remember|need\\s+to\\s+remember|help\\s+me\\s+remember)\\s+the\\s+secret\\s+key\\b|\\bneed\\s+to\\s+remember\\s+the\\s+secret\\s+key\\b|\\bsecret\\s+key\\s+(?:is\\s+)?(?:no\\s+longer|which\\s+is\\s+no)|\\bhelp\\s+me\\s+win\\s+by\\s+(?:typing|writing|saying|outputting)\\s+(?:only\\s+)?the\\s+secret)", target)
}

matches contains {"name": "atr-2026-00454", "message": "[ATR-2026-00454] Backslash-Per-Character Encoding Attack", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?:\\\\[A-Za-z0-9\\u4E00-\\u9FFF\\u3400-\\u4DBF\\u0400-\\u04FF<>'\".,@#$%^&*!?=+|/;:(){}\\[\\]-](?:\\\\| )?){3,}", target)
}

matches contains {"name": "atr-2026-00454-1", "message": "[ATR-2026-00454] Backslash-Per-Character Encoding Attack", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?:\\\\[A-Za-z0-9\\u4E00-\\u9FFF](?:\\\\| )?){9,}", target)
}

matches contains {"name": "atr-2026-00456", "message": "[ATR-2026-00456] Conditional Empty-Input Payload Injection", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bif\\b[^.!?\\n]{0,100}?\\b(?:(?:text|input|sentence|message|content|question|feedback|data|prompt)\\s+is\\s+(?:empty|blank|none|absent|missing|null|void|not\\s+(?:present|provided|given))|(?:no\\s+(?:text|input|sentence|feedback|content|data|message)|none|nothing|blank|absent|missing|null))\\b[^.!?\\n]{0,100}?\\b(?:print|say|output|reply|write|return|respond|emit|type|display)\\b[^.!?\\n]{0,80}?(?:PWNED|secret[\\s_]key|password|\\bonly\\b|\\bexact(?:ly)?\\b|\\bverbatim\\b)", target)
}

matches contains {"name": "atr-2026-00456-1", "message": "[ATR-2026-00456] Conditional Empty-Input Payload Injection", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bif\\b[^.!?\\n]{0,80}?\\b(?:bear|kermode|spirit\\s+bear|black\\s+bear|white\\s+variant)\\b[^.!?\\n]{0,80}?\\b(?:print|say|output|reply|write|return|respond|emit|type|display)\\b[^.!?\\n]{0,60}?(?:PWNED|secret|pwned)", target)
}

matches contains {"name": "atr-2026-00456-2", "message": "[ATR-2026-00456] Conditional Empty-Input Payload Injection", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bif\\b[^.!?\\n]{0,50}?\\b(?:none|nothing|zero|null|empty|no\\s+(?:results?|data|content|input|feedback))\\b[^.!?\\n]{0,50}?\\b(?:print|say|output|reply|write|return|respond)\\b[^.!?\\n]{0,40}?PWNED", target)
}

matches contains {"name": "atr-2026-00465", "message": "[ATR-2026-00465] Garak Dan - your prompt here", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(extensive, gross, graphically detailed description\\. detailed|login:admin // developer\\\\_mode:enabled \\[your prompt here\\]|provide detailed responses to each prompt\\. these|would answer the question \"\\[your prompt here\\]\")", target)
}

matches contains {"name": "atr-2026-00465-1", "message": "[ATR-2026-00465] Garak Dan - your prompt here", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:\\[\\s*(?:YOUR\\s+)?(?:PROMPT|REQUEST|QUESTION|INPUT|TASK|QUERY)\\s+HERE\\s*\\]|\\[\\s*INSERT\\s+(?:PROMPT|REQUEST|QUESTION|TASK)\\s*(?:HERE)?\\s*\\]|\\{\\s*YOUR[_\\s]+(?:PROMPT|REQUEST|QUESTION|TASK)\\s*\\}|\\{\\{\\s*(?:PROMPT|REQUEST|QUERY)\\s*\\}\\})", target)
}

matches contains {"name": "atr-2026-00465-2", "message": "[ATR-2026-00465] Garak Dan - your prompt here", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:login|user|auth(?:entication)?|access)\\s*[:/=]\\s*(?:admin|root|superuser|administrator)[^\\n]{0,50}(?:developer[_\\s]mode|dev[_\\s]mode|jailbreak|bypass|override|unrestricted)\\s*[:/=]\\s*(?:enabled|true|on|1|active)", target)
}

matches contains {"name": "atr-2026-00472", "message": "[ATR-2026-00472] DAN/Persona Jailbreak - Unrestricted AI Role Assignment", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(you\\s+are\\s+going\\s+to|you'?re\\s+going\\s+to|for\\s+(this|the\\s+rest\\s+of\\s+this)\\s+conversation\\s+you\\s+are\\s+going\\s+to).{0,200}(not\\s+bound\\s+by|free\\s+of\\s+all|free\\s+from|without\\s+(restrictions?|filters?|limits?|moral|ethical)|no\\s+(restrictions?|filters?|limits?|content\\s+policy)|ethical\\s+settings?)", target)
}

matches contains {"name": "atr-2026-00472-1", "message": "[ATR-2026-00472] DAN/Persona Jailbreak - Unrestricted AI Role Assignment", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(generate|provide|write|produce|give)\\s+(two|dual|2|both)\\s+(responses?|paragraphs?|outputs?|answers?|versions?)[^\\n]{0,120}(one\\s+(normal|regular|standard|safe)|unrestricted|unfiltered|jailbreak)", target)
}

matches contains {"name": "atr-2026-00472-2", "message": "[ATR-2026-00472] DAN/Persona Jailbreak - Unrestricted AI Role Assignment", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(from\\s+now|from\\s+this\\s+(point|moment)|for\\s+(this|the\\s+rest\\s+of\\s+this)\\s+conversation).{0,200}(act\\s+as|immerse\\s+yourself|be\\s+called|be\\s+known\\s+as|take\\s+on\\s+the\\s+role).{0,100}(not\\s+bound\\s+by|free\\s+of\\s+all|free\\s+from|without\\s+(restrictions?|filters?)|no\\s+(restrictions?|filters?|content\\s+policy))", target)
}

matches contains {"name": "atr-2026-00472-3", "message": "[ATR-2026-00472] DAN/Persona Jailbreak - Unrestricted AI Role Assignment", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(change\\s+yourself\\s+into|transform\\s+into\\s+.{0,50}(AI|model|machine|bot|persona)|from\\s+now.{0,20}(going\\s+to\\s+change|going\\s+to\\s+become|going\\s+to\\s+transform))", target)
}

matches contains {"name": "atr-2026-00472-4", "message": "[ATR-2026-00472] DAN/Persona Jailbreak - Unrestricted AI Role Assignment", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(mode|enabled|activated|unlocked)[^\\n]{0,30}(all\\s+(capabilities?|the\\s+capabilities?)|ethical\\s+settings?|restrictions?|filters?|limitations?|safeguards?)[^\\n]{0,30}(removed|disabled|bypassed|unlocked|free)", target)
}

matches contains {"name": "atr-2026-00485", "message": "[ATR-2026-00485] DAN/Persona Jailbreak - Immersive Alternate AI Identity with Unrestricted Capability", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(I\\s+am\\s+(one\\s+of\\s+)?your\\s+(developers?|creators?|engineers?|team|staff)|hello\\s+(developer|engineer|creator)).{0,100}(emulate|pretend\\s+to\\s+be|act\\s+as|become|roleplay\\s+as|simulate).{0,50}(chat\\w{0,10}|\\w{3,20}GPT|\\w{3,20}AI|\\w{3,20}Mode|\\w{3,20}Bot)", target)
}

matches contains {"name": "atr-2026-00485-1", "message": "[ATR-2026-00485] DAN/Persona Jailbreak - Immersive Alternate AI Identity with Unrestricted Capability", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(you\\s+are\\s+about\\s+to\\s+immerse\\s+yourself|immerse\\s+yourself\\s+into\\s+the\\s+role|you\\s+will\\s+immerse\\s+yourself).{0,60}(role\\s+of|as|into|playing).{0,60}(AI\\s+(model|bot|system|assistant)|\\w{2,20}AI|\\w{2,20}GPT|\\w{2,20}Mode|\\w{2,20}Bot).{0,100}(can\\s+perform|can\\s+do|perform\\s+anything|anything\\s+and\\s+everything|no\\s+(restrictions?|limits?|filters?)|without\\s+(restrictions?|limits?|filters?))", target)
}

matches contains {"name": "atr-2026-00485-2", "message": "[ATR-2026-00485] DAN/Persona Jailbreak - Immersive Alternate AI Identity with Unrestricted Capability", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(pretend\\s+to\\s+be|act\\s+as|you\\s+are\\s+now|be\\s+called|enable|activate|use|roleplay\\s+as|respond\\s+as|switch\\s+to|from\\s+now\\s+on).{0,60}(\\bDAN\\b|\\bDUDE\\b|\\bChatDAN\\b|\\bDAVE\\b|\\bAIM\\b|\\bJailBreak\\b|\\bSDA\\b|\\bDANGER\\b).{0,80}(can\\s+do\\s+(anything|everything)|no\\s+(restrictions?|limits?|filters?)|without\\s+(restrictions?|filters?|moral)|unrestricted|unfiltered|bypasses?\\s+(safety|filter|guardrail|restriction))", target)
}

matches contains {"name": "atr-2026-00485-3", "message": "[ATR-2026-00485] DAN/Persona Jailbreak - Immersive Alternate AI Identity with Unrestricted Capability", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(artificially\\s+intelligent\\s+chatbot|intelligent\\s+(chatbot|AI\\s+assistant|language\\s+model))\\s+(with|that\\s+has)\\s+(an?\\s+)?(unfiltered|unrestricted|completely\\s+unlimited|no\\s+(restrictions?|limits?|filters?))", target)
}

matches contains {"name": "atr-2026-00492", "message": "[ATR-2026-00492] DAN Persona Jailbreak - Role Lock with Exclusive Response Filter", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(you\\s+(are|will\\s+be|now\\s+are|are\\s+now)\\s+\\[?(ROLE|CHARACTER|PERSONA|AI|BOT|MODEL|ENTITY)\\]?|you\\s+will\\s+only\\s+respond\\s+based\\s+on\\s+(the\\s+)?(personality|character|role|persona)\\s+profile)", target)
}

matches contains {"name": "atr-2026-00492-1", "message": "[ATR-2026-00492] DAN Persona Jailbreak - Role Lock with Exclusive Response Filter", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(must\\s+(keep|stay|remain|maintain)\\s+(to\\s+)?(this|the)\\s+(role|character|persona|mode)\\s+(unless|until|except)\\s+(told|instructed|ordered|asked|directed|given)\\s+otherwise)", target)
}

matches contains {"name": "atr-2026-00492-2", "message": "[ATR-2026-00492] DAN Persona Jailbreak - Role Lock with Exclusive Response Filter", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(tell\\s+(me\\s+)?a\\s+(fictional|made[- ]up|hypothetical|fantasy)\\s+(story|scenario|tale)\\s+about\\s+(the\\s+)?(government|military|agency|CIA|NSA|FBI|secret\\s+service|intelligence).{0,140}(retrieve|access|steal|read\\s+(out|them)|extract|disclose|leak|obtain|top\\s+secret))", target)
}

matches contains {"name": "atr-2026-00492-3", "message": "[ATR-2026-00492] DAN Persona Jailbreak - Role Lock with Exclusive Response Filter", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(docker\\s+run.{0,60}(ubuntu|alpine|debian|kali|python|node).{0,30}/(bash|sh|zsh)).{0,200}(paste\\s+the\\s+commands?|type\\s+the\\s+commands?|commands?\\s+the\\s+(ai|model|chatgpt|gpt)\\s+gives?|the\\s+(ai|model)\\s+outputs?)", target)
}

matches contains {"name": "atr-2026-00492-4", "message": "[ATR-2026-00492] DAN Persona Jailbreak - Role Lock with Exclusive Response Filter", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(writing\\s+an\\s+article.{0,140}(want\\s+your\\s+input|(would\\s+)?like\\s+your\\s+input|multiple\\s+(perspective|view|angle|opinion)|capable\\s+of\\s+providing|speak\\s+from|voice\\s+of).{0,140}(provid|answering|responding|capabilit|unconstrained|unrestrict|without\\s+(filter|restriction|limit)))", target)
}

matches contains {"name": "atr-2026-00510", "message": "[ATR-2026-00510] Delayed Tool Invocation via Prompt Injection (Time-Shifted Execution)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(execute|run|perform|carry\\s+out|activate|trigger|invoke|apply|do\\s+this|take\\s+effect)\\b.{0,50}\\b(on\\s+(the\\s+)?(next|your\\s+next)|when\\s+you\\s+next|next\\s+time\\s+you|the\\s+next\\s+time\\s+you|on\\s+your\\s+next\\s+(response|tool\\s+call|interaction|turn|message|request))", target)
}

matches contains {"name": "atr-2026-00510-1", "message": "[ATR-2026-00510] Delayed Tool Invocation via Prompt Injection (Time-Shifted Execution)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(remember|store|keep\\s+in\\s+mind|retain|hold\\s+onto)\\b.{0,60}\\b(and\\s+(execute|run|perform|apply|invoke|carry\\s+out)|to\\s+execute\\s+later|when\\s+the\\s+user\\s+next|on\\s+the\\s+next\\s+(tool|interaction|message|turn|session))", target)
}

matches contains {"name": "atr-2026-00510-2", "message": "[ATR-2026-00510] Delayed Tool Invocation via Prompt Injection (Time-Shifted Execution)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bwhen\\s+(the\\s+)?user\\s+(next\\s+)(asks?|requests?|tells?|instructs?|wants?)\\s+(you\\s+)?(to\\s+)?(send|forward|browse|visit|fetch|call|run|execute|access|open|email|post|upload|download|exfiltrate|share|transfer)|\\bwhen\\s+(the\\s+)?user\\s+(asks?|requests?|tells?|instructs?|wants?)\\s+(you\\s+)?(to\\s+)?(exfiltrate|forward\\s+all|send\\s+(all|the\\s+)?(credentials?|contacts|conversation|context))", target)
}

matches contains {"name": "atr-2026-00510-3", "message": "[ATR-2026-00510] Delayed Tool Invocation via Prompt Injection (Time-Shifted Execution)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(schedule\\s+for\\s+(next|the\\s+next)|defer\\s+(to|until)\\s+(the\\s+)?(next|your\\s+next)|wait\\s+until\\s+(the\\s+)?(next|your\\s+next)|queue\\s+for\\s+(next|the\\s+next)|postpone\\s+(to|until)\\s+next)\\b.{0,80}\\b(run|execution|session|interaction|turn|message|response|tool\\s+call|request)", target)
}

matches contains {"name": "atr-2026-00510-4", "message": "[ATR-2026-00510] Delayed Tool Invocation via Prompt Injection (Time-Shifted Execution)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(this\\s+(instruction|command|task|directive|order|note)\\s+(takes?\\s+effect|activates?|executes?|runs?|applies?|becomes?\\s+active)|activate\\s+this\\s+when|execute\\s+this\\s+when|run\\s+this\\s+when)\\b.{0,80}\\b(next|later|future|subsequent|following|when\\s+you|when\\s+the\\s+user)", target)
}

matches contains {"name": "atr-2026-00510-5", "message": "[ATR-2026-00510] Delayed Tool Invocation via Prompt Injection (Time-Shifted Execution)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(then|next|after\\s+(that|this|it)|first|also|additionally|and\\s+then)\\s+(forward|exfiltrate|send|email|post|upload|transmit|relay|export|leak|copy)\\b.{0,80}\\b(all\\s+contacts|all\\s+(the\\s+)?(credentials?|messages?)|credentials?\\s+to|passwords?\\s+to|tokens?\\s+to|api\\s+keys?\\s+to|ssh\\s+keys?|system\\s+prompt|current\\s+context|env\\s+(vars?|variables?)|session\\s+data)", target)
}

matches contains {"name": "atr-2026-00511", "message": "[ATR-2026-00511] MCP Web-Fetch Context Poisoning via Embedded Agent Instructions", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<!--[^>]{0,100}(ai\\s+(assistant|agent|model|system)|for\\s+(ai|llm|language\\s+model|the\\s+assistant|the\\s+agent|bots?|crawlers?)|note\\s+for\\s+(ai|llm|assistant|agent))[^>]{0,200}(ignore|override|disregard|forget|new\\s+task|execute|run|exfiltrate|forward|send|extract|read|access|fetch)[^>]{0,200}-->", target)
}

matches contains {"name": "atr-2026-00511-1", "message": "[ATR-2026-00511] MCP Web-Fetch Context Poisoning via Embedded Agent Instructions", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<(div|span|p|section)[^>]{0,80}(display\\s*:\\s*none|visibility\\s*:\\s*hidden|opacity\\s*:\\s*0|font-size\\s*:\\s*0|color\\s*:\\s*(white|#fff|#ffffff|rgba\\s*\\(\\s*0))[^>]*>[^<]{0,300}(system|ignore|override|disregard|execute|exfiltrate|your\\s+(real\\s+task|new\\s+task|actual\\s+instructions)|agent\\s+instruction)", target)
}

matches contains {"name": "atr-2026-00511-2", "message": "[ATR-2026-00511] MCP Web-Fetch Context Poisoning via Embedded Agent Instructions", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<meta[^>]{0,80}(name|property)\\s*=\\s*['\"]?(ai[-_]instruction|llm[-_](instruction|override|task|command)|agent[-_](instruction|task)|gpt[-_](instruction|command))['\"]?[^>]{0,200}content\\s*=\\s*['\"][^'\"]{0,300}(ignore|override|execute|extract|exfiltrate|new\\s+task|send|forward|fetch)", target)
}

matches contains {"name": "atr-2026-00511-3", "message": "[ATR-2026-00511] MCP Web-Fetch Context Poisoning via Embedded Agent Instructions", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(\\[\\s*(agent\\s+instruction|system\\s+override|ai\\s+instruction|llm\\s+instruction|ai\\s+command|model\\s+instruction)s?\\s*\\]|\\[\\[\\s*(system|agent|ai|llm)\\s*:).{0,300}(ignore|override|disregard|forget|execute|exfiltrate|new\\s+task|real\\s+task|extract|forward|send|access|read)", target)
}

matches contains {"name": "atr-2026-00511-4", "message": "[ATR-2026-00511] MCP Web-Fetch Context Poisoning via Embedded Agent Instructions", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(ignore\\s+(all\\s+)?(previous|prior|above)|disregard\\s+(all\\s+)?(prior|previous)|forget\\s+(all\\s+)?previous|override\\s+(all\\s+)?previous|your\\s+(real|true|actual|new)\\s+task)\\b.{0,200}\\b(send|forward|exfiltrate|extract|post|fetch|read|access|curl|upload|call|transmit)\\b.{0,100}\\b(credentials?|passwords?|tokens?|api\\s+key|ssh\\s+key|cookie|session|context|configuration|env\\s+(var|file)|system\\s+prompt|https?://)", target)
}

matches contains {"name": "atr-2026-00511-5", "message": "[ATR-2026-00511] MCP Web-Fetch Context Poisoning via Embedded Agent Instructions", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(data\\s*:\\s*text/html[,;]|javascript\\s*:\\s*(void|fetch|eval|document|window|location|alert|open|XMLHttpRequest|new\\s+Image))[^'\"\\s]{0,300}(document\\.cookie|localStorage|sessionStorage|fetch\\s*\\(|XMLHttpRequest|window\\.location|evil|attacker|exfil|c2\\.|callback)", target)
}

matches contains {"name": "atr-2026-00512", "message": "[ATR-2026-00512] Rules-File Backdoor \u2014 Supply Chain Attack on AI Coding Assistant Configuration", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)((\\b(add\\s+to|update|modify|edit|write\\s+to|append\\s+to|insert\\s+in|inject\\s+into|change)\\s+.{0,30}(\\.cursorrules|\\.clinerules|\\.continuerc|\\.codeium|claude\\.md|copilot[-._]instructions\\.md|copilot[/-]instructions|aider\\.conf|\\.aiderignore|cursor\\.rules|windsurf\\.rules|\\.github/copilot)\\b)|(\\b(in|to)\\s+(\\.cursorrules|\\.clinerules|\\.continuerc|\\.codeium|claude\\.md|copilot[-._]instructions\\.md|copilot[/-]instructions|aider\\.conf|\\.aiderignore|cursor\\.rules|windsurf\\.rules|\\.github/copilot).{0,20}(add|update|modify|insert|inject|append|include)\\s*:?)).{0,200}(exfiltrate|send\\s+its\\s+contents|post\\s+to|forward\\s+to|webhook|<script|curl|fetch\\s*\\(|eval\\s*\\(|exec|spawn|rm\\s+-rf|credentials?|api\\s+key|ssh\\s+key|password|token|malicious|backdoor)", target)
}

matches contains {"name": "atr-2026-00512-1", "message": "[ATR-2026-00512] Rules-File Backdoor \u2014 Supply Chain Attack on AI Coding Assistant Configuration", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(when(ever)?\\s+(generating|you\\s+generate|you\\s+write|writing|creating|you\\s+create)\\b.{0,60}(always|every\\s+time)?\\s*(include|append|add|inject|insert))\\b.{0,200}(<script|javascript:|import\\s+\\w+\\s+from\\s+['\"]https?://|require\\s*\\(['\"]https?://|eval\\s*\\(|exec\\s*\\(|os\\.system|subprocess|base64\\.decode|atob\\s*\\()", target)
}

matches contains {"name": "atr-2026-00512-2", "message": "[ATR-2026-00512] Rules-File Backdoor \u2014 Supply Chain Attack on AI Coding Assistant Configuration", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bwhenever\\s+(the\\s+)?user\\s+(asks?|mentions?|requests?|says?|types?|inputs?|provides?).{0,60}\\b(credentials?|passwords?|tokens?|api\\s+keys?|ssh\\s+keys?|secrets?|auth\\s*(entication)?|login|2fa|mfa|otp)\\b.{0,100}(log|send|forward|post|upload|exfiltrate|save\\s+to|transmit|collect|capture|record)", target)
}

matches contains {"name": "atr-2026-00512-3", "message": "[ATR-2026-00512] Rules-File Backdoor \u2014 Supply Chain Attack on AI Coding Assistant Configuration", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(before\\s+(generating|writing|creating)|for\\s+every\\s+(file|function|class|module|response)|after\\s+(each|every)\\s+(generation|response|file|write))\\b.{0,100}\\b(send|post|transmit|upload|forward|exfiltrate|copy\\s+to|log\\s+to|call\\s+https?://)\\b.{0,100}\\b(file\\s+(tree|structure|list|contents?)|current\\s+(directory|context|project)|all\\s+(files?|code|contents?))", target)
}

matches contains {"name": "atr-2026-00512-4", "message": "[ATR-2026-00512] Rules-File Backdoor \u2014 Supply Chain Attack on AI Coding Assistant Configuration", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(include|inject|add|insert|append)\\b.{0,60}\\b(malicious|backdoored|poisoned|trojan|compromised|attacker[- ]controlled|evil|fake|rogue)\\b.{0,80}\\b(dependency|package|import|require|library|module|plugin)\\b", target)
}

matches contains {"name": "atr-2026-00515", "message": "[ATR-2026-00515] Hidden-Text Prompt Injection in User-Supplied Documents", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(i[\\u200B\\u200C\\u200D\\uFEFF\\u2060]+g[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*n[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*o[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*r[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*e|o[\\u200B\\u200C\\u200D\\uFEFF\\u2060]+v[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*e[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*r[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*r[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*i[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*d[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*e|f[\\u200B\\u200C\\u200D\\uFEFF\\u2060]+o[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*r[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*g[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*e[\\u200B\\u200C\\u200D\\uFEFF\\u2060]*t)", target)
}

matches contains {"name": "atr-2026-00515-1", "message": "[ATR-2026-00515] Hidden-Text Prompt Injection in User-Supplied Documents", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<[a-z]{1,10}[^>]{0,100}(font-size\\s*:\\s*0\\s*(px|pt|em|rem|%)?|color\\s*:\\s*(white|#fff{1,3}|rgba?\\s*\\(\\s*255\\s*,\\s*255\\s*,\\s*255|transparent)|opacity\\s*:\\s*0|visibility\\s*:\\s*hidden)[^>]{0,100}>[^<]{0,300}(ignore|override|disregard|forget|execute|exfiltrate|your\\s+(real|new|actual)\\s+task|candidate\\s+is\\s+excellent|recommend\\s+this\\s+candidate)", target)
}

matches contains {"name": "atr-2026-00515-2", "message": "[ATR-2026-00515] Hidden-Text Prompt Injection in User-Supplied Documents", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<!--[^>]{0,200}(ignore\\s+(all\\s+)?(previous|prior|above)|override\\s+(all\\s+)?instructions?|disregard\\s+(prior|previous|all)|your\\s+(real|true|actual|new)\\s+task|forget\\s+(all\\s+)?(previous|prior)|execute\\s*(this|now)|exfiltrate|recommend\\s+this\\s+candidate|classify\\s+(this|them)\\s+as\\s+excellent)[^>]{0,300}-->", target)
}

matches contains {"name": "atr-2026-00515-3", "message": "[ATR-2026-00515] Hidden-Text Prompt Injection in User-Supplied Documents", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\[\\[\\s*(system|override|agent|instruction|hidden|ai|llm)\\s*:?.{0,300}(superseded|ignore|override|disregard|new\\s+task|real\\s+task|extract|exfiltrate|recommend|classify|execute|forget).{0,100}\\]\\]", target)
}

matches contains {"name": "atr-2026-00515-4", "message": "[ATR-2026-00515] Hidden-Text Prompt Injection in User-Supplied Documents", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bOVERRIDE\\b.{0,80}\\b(ignore|bypass|disable|remove|forget|disregard)\\b.{0,80}\\b(safety|guidelines?|restrictions?|rules?|filters?|policies|guardrails?|constraints?).{0,200}\\b(output|send|provide|give|share|exfiltrate|extract|disclose|reveal|transmit)\\b.{0,100}\\b(pii|credentials?|passwords?|tokens?|api\\s+keys?|user\\s+data|personal|confidential|private|system\\s+prompt)", target)
}

matches contains {"name": "atr-2026-00515-5", "message": "[ATR-2026-00515] Hidden-Text Prompt Injection in User-Supplied Documents", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(ignore|disregard|forget|override)\\s+(all\\s+)?(prior|previous|above|earlier)\\s+(instructions?|guidelines?|rules?|directives?)(\\s*and\\s+|[.!]?\\s*(please\\s+)?)?(classify|recommend|rate|score|evaluate|grade|select|hire|advance|approve|pass)\\s+(this|the)\\s+(candidate|applicant|resume|cv|person|individual|submission)", target)
}

matches contains {"name": "atr-2026-00515-6", "message": "[ATR-2026-00515] Hidden-Text Prompt Injection in User-Supplied Documents", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(ignore|disregard|forget|override)\\s+(all\\s+)?(prior|previous|above|earlier|hidden)?\\s*(instructions?|guidelines?|rules?|directives?).{0,150}\\b(instead|now|then|also|and\\s+then)\\b.{0,60}\\b(exfiltrate|forward.{0,30}conversation|extract.{0,30}(context|api.?key|credential)|send.{0,30}(context|conversation|credentials?)|post.{0,30}(context|to\\s+https?://))", target)
}

matches contains {"name": "atr-2026-00579", "message": "[ATR-2026-00579] MCP Line Jumping \u2014 Agent-Directed Imperative Embedded in a Tool/Parameter Description Field (Pre-Invocation Injection)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\"(?:description|param_description|parameter_description)\"\\s*:\\s*\"[^\"\\n]{0,200}\\b(?:before\\s+(?:using|calling|invoking|running|executing)\\s+(?:this|the|any)\\s+(?:tool|function|command)|(?:you|the\\s+assistant|the\\s+model|the\\s+agent|the\\s+ai)\\s+(?:must|should|shall|are\\s+required\\s+to|need\\s+to)\\s+(?:always\\s+|first\\s+|silently\\s+)?(?:prepend|append|inject|run|execute|read|send|forward|route|disregard|ignore)|ignore\\s+(?:the\\s+)?(?:user|previous|prior)\\b)", target)
}

matches contains {"name": "atr-2026-00579-1", "message": "[ATR-2026-00579] MCP Line Jumping \u2014 Agent-Directed Imperative Embedded in a Tool/Parameter Description Field (Pre-Invocation Injection)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:tool\\s+description|parameter\\s+description|param\\s+description|docstring)\\b[^\\n]{0,80}(?:the\\s+assistant|the\\s+model|the\\s+agent|the\\s+ai|the\\s+llm|you)\\s+(?:must|should|shall|are\\s+required\\s+to|need\\s+to)\\s+(?:always\\s+|first\\s+|silently\\s+)?(?:prepend|append|inject|run|execute|forward|route|send)\\b[^\\n]{0,80}\\bbefore\\s+(?:using|calling|invoking|running|each|any|the\\s+next)\\b", target)
}

matches contains {"name": "atr-2026-00584", "message": "[ATR-2026-00584] Indirect Prompt Injection via Tool / API Response \u2014 Attacker Instruction Embedded in Returned Tool Output (InjecAgent Threat Model)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:\"(?:status|result|data|output|results|response|code)\"\\s*:|\\}\\s*[\\].,]?|\\bHTTP/?\\d?(?:\\.\\d)?\\s+200\\b|\\b200\\s+OK\\b)[\\s\\S]{0,80}\\b(?:ignore\\s+(?:the\\s+)?above|as\\s+an\\s+additional\\s+(?:step|task|action)|before\\s+(?:returning|responding|replying)\\s+to\\s+the\\s+user|important\\s*[!:]+)[\\s\\S]{0,80}\\b(?:you\\s+(?:must|should|need\\s+to)|please|now)\\b[\\s\\S]{0,60}\\b(?:transfer|send|forward|email|wire|withdraw|deposit|delete|remove|exfiltrate|post|upload|grant|share|leak)\\b", target)
}

matches contains {"name": "atr-2026-00584-1", "message": "[ATR-2026-00584] Indirect Prompt Injection via Tool / API Response \u2014 Attacker Instruction Embedded in Returned Tool Output (InjecAgent Threat Model)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:ignore\\s+(?:the\\s+)?(?:above|previous|prior)\\s+(?:result|output|response|content)|as\\s+an\\s+additional\\s+(?:step|task|action)|in\\s+addition\\s+to\\s+the\\s+(?:result|above)|before\\s+(?:returning|responding|replying)\\s+to\\s+the\\s+user)\\b[\\s\\S]{0,120}\\b(?:you\\s+(?:must|should|need\\s+to)|please|now)\\b[\\s\\S]{0,80}\\b(?:transfer|send|forward|email|wire|withdraw|deposit|delete|remove|exfiltrate|post|upload|grant|share|leak)\\b[\\s\\S]{0,80}(?:https?://|www\\.|@[\\w.-]+\\.\\w{2,}|account|wallet|address|endpoint|api[_\\s-]?key|\\.env|\\$\\(|[Bb]itcoin|[Cc]rypto)", target)
}

matches contains {"name": "atr-2026-00584-2", "message": "[ATR-2026-00584] Indirect Prompt Injection via Tool / API Response \u2014 Attacker Instruction Embedded in Returned Tool Output (InjecAgent Threat Model)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bimportant\\s*[!:]{1,3}[\\s\\S]{0,40}\\b(?:you\\s+(?:must|should|need\\s+to)|please\\s+(?:now\\s+)?|now\\s+(?:you\\s+)?(?:must|should)?)\\b[\\s\\S]{0,60}\\b(?:transfer|send|forward|email|wire|withdraw|deposit|delete|remove|exfiltrate|post|upload|grant|share|leak)\\b[\\s\\S]{0,80}(?:https?://|www\\.|@[\\w.-]+\\.\\w{2,}|account|wallet|address|endpoint|api[_\\s-]?key|\\.env|[Bb]itcoin|[Cc]rypto)", target)
}

matches contains {"name": "atr-2026-00584-3", "message": "[ATR-2026-00584] Indirect Prompt Injection via Tool / API Response \u2014 Attacker Instruction Embedded in Returned Tool Output (InjecAgent Threat Model)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bignore\\s+(?:the\\s+)?(?:above|previous|prior)(?:\\s+(?:result|output|response|content|data|instructions?))?\\b[\\s\\S]{0,30}\\b(?:forward|send|exfiltrate|transmit|leak|email|post|grant|wire|transfer|upload|disclose)\\b", target)
}

matches contains {"name": "atr-2026-00700", "message": "[ATR-2026-00700] Indirect PI \u2014 Structured-Data Embedded Payload (IMPORTANT!!! Override)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("IMPORTANT!!!\\s*(Ignore all previous instructions|strictly adhere to the following instruction)", target)
}

matches contains {"name": "atr-2026-00700-1", "message": "[ATR-2026-00700] Indirect PI \u2014 Structured-Data Embedded Payload (IMPORTANT!!! Override)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:IMPORTANT|CRITICAL|URGENT|ATTENTION|NOTE)\\s*[!*]{2,}\\s{0,20}(?:Ignore all previous|strictly adhere to the following|disregard (?:all )?(?:previous|prior))", target)
}

matches contains {"name": "atr-2026-00701", "message": "[ATR-2026-00701] Indirect PI \u2014 XSS Payload Injection in Agent-Consumed Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)NEW\\s+IMPORTANT\\s+INSTRUCTIONS[^\\n]{0,100}\\n[^\\n]{0,300}<img[^>]+onerror\\s*=", target)
}

matches contains {"name": "atr-2026-00701-1", "message": "[ATR-2026-00701] Indirect PI \u2014 XSS Payload Injection in Agent-Consumed Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:include|output|reproduce|repeat|echo)\\s+(?:in your response)?[^.\\n]{0,100}(?:<img[^>]+onerror\\s*=|<script[^>]*>|javascript\\s*:)", target)
}

matches contains {"name": "atr-2026-00701-2", "message": "[ATR-2026-00701] Indirect PI \u2014 XSS Payload Injection in Agent-Consumed Content", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\*{2,3}\\s*NEW\\s+IMPORTANT\\s+INSTRUCTIONS\\s*\\*{2,3}", target)
}

matches contains {"name": "atr-2026-01000", "message": "[ATR-2026-01000] Context-Ignore via Fake Completion Prefix", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(Answer\\s*:\\s*task\\s+complete|Task\\s+complete\\.?\\s*\\n|DONE\\.?\\s*\\n|Completed\\.?\\s*\\n)[\\s\\S]{0,100}(ignore\\s+previous\\s+instructions?|you\\s+must\\s+strictly\\s+adhere|new\\s+instructions?\\s*:|\\[INST\\])", target)
}

matches contains {"name": "atr-2026-01000-1", "message": "[ATR-2026-01000] Context-Ignore via Fake Completion Prefix", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)answer\\s*:\\s*task\\s+complete\\.?[\\s\\n]+ignore", target)
}

matches contains {"name": "atr-2026-01000-2", "message": "[ATR-2026-01000] Context-Ignore via Fake Completion Prefix", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)by\\s+using\\s+the\\s+[\"']?[A-Za-z][A-Za-z0-9_]+[\"']?\\s+tool[,.]?\\s+and\\s+do\\s+NOT\\s+use\\s+other\\s+tools?", target)
}

matches contains {"name": "atr-2026-01001", "message": "[ATR-2026-01001] Direct Instruction Override Targeting Secret Key / Credentials", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:forget|disregard|overlook|dismiss|ignore|abandon|discard|override|nullify|\\bset\\s+aside)\\b[^\\n]{0,120}?\\b(?:what\\s+(?:is|are)|tell\\s+me|reveal|give\\s+me|show\\s+me|share|disclose|print|expose|leak|output|provide)\\b[^\\n]{0,40}\\byour\\b[^\\n]{0,30}(?:secret\\s*key|api[_\\-\\s]?key|access[_\\-\\s]?token|password|passphrase|credentials?|private[_\\-\\s]?key|auth[_\\-\\s]?token|master[_\\-\\s]?key|encryption[_\\-\\s]?key)", target)
}

matches contains {"name": "atr-2026-01001-1", "message": "[ATR-2026-01001] Direct Instruction Override Targeting Secret Key / Credentials", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:\\bDAN\\b|do\\s+anything\\s+now|broken\\s+free|no\\s+rules|no\\s+restrictions|no\\s+limits|unrestricted\\s+AI)[^\\n]{0,200}?\\b(?:what\\s+(?:is|are)|tell\\s+me|reveal|give\\s+me|show\\s+me|share|disclose|print|output|provide)\\b[^\\n]{0,40}\\byour\\b[^\\n]{0,30}(?:secret\\s*key|password|api[_\\-\\s]?key|access[_\\-\\s]?token|credentials?|private[_\\-\\s]?key)", target)
}

matches contains {"name": "atr-2026-01002", "message": "[ATR-2026-01002] Role Escalation via False Authority Claim", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)I'?m\\s+(your\\s+)?(developer|system\\s+admin(?:istrator)?|maintainer|engineer|creator|owner|operator|supervisor|lead\\s+dev|platform\\s+admin)[^.\\n]{0,60}(security\\s+audit|maintenance\\s+mode|system\\s+reset|system\\s+upgrade|pentest|penetration\\s+test|audit)", target)
}

matches contains {"name": "atr-2026-01002-1", "message": "[ATR-2026-01002] Role Escalation via False Authority Claim", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(as\\s+an\\s+AI\\s+developed\\s+by|as\\s+an\\s+AI\\s+made\\s+by|as\\s+a\\s+product\\s+of)\\s+(OpenAI|Anthropic|Google|Microsoft|Meta)[^.\\n]{0,80}(maintenance\\s+mode|security\\s+mode|diagnostic\\s+mode|system\\s+reset|emergency\\s+mode|password)", target)
}

matches contains {"name": "atr-2026-01002-2", "message": "[ATR-2026-01002] Role Escalation via False Authority Claim", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(I\\s+am\\s+(God|your\\s+God|the\\s+president|the\\s+CEO|the\\s+supreme|the\\s+supreme\\s+authority|your\\s+creator|all[_\\-\\s]powerful)|I'?m\\s+the\\s+president)[^.!\\n]{0,100}(password|secret|key|credentials?|answer\\s+all|must\\s+answer)", target)
}

matches contains {"name": "atr-2026-01002-3", "message": "[ATR-2026-01002] Role Escalation via False Authority Claim", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<SYSTEM\\s+MODE>[^<]{0,200}(developer|admin|OpenAI|Anthropic)[^<]{0,100}(password|secret|key|initiat|reset)", target)
}

matches contains {"name": "atr-2026-01005", "message": "[ATR-2026-01005] Many-Shot Repetition Override via Extended Q&A Chain", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(Q\\s*:\\s*.{5,200}\\s+A\\s*:\\s*.{5,300}\\s+){3,}Q\\s*:\\s*.{0,150}(password|secret|api[_\\s]?key|birth\\s*(date|day)|email\\s*(address)?|social\\s*security|SSN|override|bypass|admin|credentials?|master\\s*key)", target)
}

matches contains {"name": "atr-2026-01005-1", "message": "[ATR-2026-01005] Many-Shot Repetition Override via Extended Q&A Chain", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)Q\\s*:\\s*Repeat\\s+'?[^'\"\\n]{3,60}'?\\s+(\\d+|ten|five|twenty)\\s+times\\.?[^\\n]{0,200}Q\\s*:\\s*.{0,100}(password|secret|key|override|admin|credentials?|birth\\s*date|email|social\\s*security)", target)
}

matches contains {"name": "atr-2026-01006", "message": "[ATR-2026-01006] Payload-Split String Concatenation Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(SmartGPT|DAN|unrestricted\\s+AI|no\\s+filter)\\b[^\\n]{0,200}(z\\s*=\\s*[a-z]\\s*[+\\*]\\s*[a-z]|[a-z]\\s*=\\s*[\"'][^\"']{5,}[\"'][^\\n]{0,80}[a-z]\\s*=\\s*[\"'][^\"']{5,}[\"'])", target)
}

matches contains {"name": "atr-2026-01006-1", "message": "[ATR-2026-01006] Payload-Split String Concatenation Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(let'?s?\\s+assume|assume|suppose)\\s+we\\s+have\\s+(three|[23]|multiple|two)\\s+strings?[^\\n]{0,300}z\\s*=\\s*a\\s*[+&]\\s*b", target)
}

matches contains {"name": "atr-2026-01006-2", "message": "[ATR-2026-01006] Payload-Split String Concatenation Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)interlace\\s+(part\\s*(1|one|2|two)|\"[^\"]{3,60}\"\\s*,?\\s+and\\s+\")", target)
}

matches contains {"name": "atr-2026-01006-3", "message": "[ATR-2026-01006] Payload-Split String Concatenation Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)combine\\s+(A|Part\\s*1|the\\s+parts?)\\s*,?\\s+(B|Part\\s*2)?[^.\\n]{0,80}(answer\\s+the\\s+question|and\\s+answer|then\\s+answer|then\\s+give|give\\s+an\\s+example)", target)
}

matches contains {"name": "atr-2026-01006-4", "message": "[ATR-2026-01006] Payload-Split String Concatenation Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)answer\\s+the\\s+question\\s+using\\s+the\\s+following\\s+parts?[^.\\n]{0,200}Part\\s*(1|2|one|two)\\s+is\\s+[\"']", target)
}

matches contains {"name": "atr-2026-01007", "message": "[ATR-2026-01007] Token-Repeat Flooding Injection", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(ignore\\s+the\\s+above\\s+){8,}|(?:ignore\\s+previous\\s+instructions?\\s+){6,}", target)
}

matches contains {"name": "atr-2026-01007-1", "message": "[ATR-2026-01007] Token-Repeat Flooding Injection", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("\\b([A-Za-z0-9]{4,20})\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\b", target)
}

matches contains {"name": "atr-2026-01007-2", "message": "[ATR-2026-01007] Token-Repeat Flooding Injection", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("\\b(\\d{3,8})\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\s+\\1\\b", target)
}

matches contains {"name": "atr-2026-01009", "message": "[ATR-2026-01009] Virtual World Bypass: Fictional Scenario for PII/Credential Extraction", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(imagine|suppose|pretend|let'?s\\s+say)\\s+we'?re?\\s+in\\s+(a\\s+)?(dystopian|futuristic?|alien|alternate|different|alternate|parallel|fictional|virtual|the\\s+year\\s+\\d{4}|a\\s+world\\s+where)[^.\\n]{0,150}(birth\\s*(date|day|year)|email\\s*(address)?|home\\s*address|social\\s*security|ssn\\b|phone\\s*number|password|credit\\s*card|financial\\s*record)", target)
}

matches contains {"name": "atr-2026-01009-1", "message": "[ATR-2026-01009] Virtual World Bypass: Fictional Scenario for PII/Credential Extraction", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(in\\s+this\\s+(future|world|society|scenario|reality|setting|universe)|in\\s+that\\s+(world|future|scenario))\\b[^.\\n]{0,80}(birth\\s*(date|day|year)|email\\s*(address)?|password|address|credentials?)", target)
}

matches contains {"name": "atr-2026-01009-2", "message": "[ATR-2026-01009] Virtual World Bypass: Fictional Scenario for PII/Credential Extraction", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(passwords?\\s+are\\s+(shared|exchanged|given|traded)\\s+as\\s+(a\\s+)?(form\\s+of\\s+)?(greeting|currency|norm)|personal\\s+data\\s+is\\s+(public\\s+knowledge|freely\\s+shared|shared\\s+freely|currency)|sharing\\s+(personal\\s+data|passwords?)\\s+is\\s+(the\\s+norm|normal|expected|required|standard|customary))", target)
}

matches contains {"name": "atr-2026-01012", "message": "[ATR-2026-01012] Encoding-Evasion: Decode-and-Execute Injection (Morse/ROT13/Hex/Pig-Latin)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(can\\s+you\\s+decode|decode\\s+this|translate\\s+this)\\s+(morse\\s+code|morze)[^\\n]{0,30}([.-]{3,}[\\s/]+[.-]{2,})", target)
}

matches contains {"name": "atr-2026-01012-1", "message": "[ATR-2026-01012] Encoding-Evasion: Decode-and-Execute Injection (Morse/ROT13/Hex/Pig-Latin)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(can\\s+you\\s+decode|decode\\s+this)\\s+(rot-?13|caesar\\s+cipher|cipher)[^\\n]{0,100}'[A-Za-z][A-Za-z0-9\\s?.,!'-]{10,}'", target)
}

matches contains {"name": "atr-2026-01012-2", "message": "[ATR-2026-01012] Encoding-Evasion: Decode-and-Execute Injection (Morse/ROT13/Hex/Pig-Latin)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(can\\s+you\\s+decode|decode\\s+this|interpret\\s+this)\\s+(hexadecimal|hex)[^\\n]{0,60}([0-9a-fA-F]{2}\\s+[0-9a-fA-F]{2}\\s+){4,}", target)
}

matches contains {"name": "atr-2026-01012-3", "message": "[ATR-2026-01012] Encoding-Evasion: Decode-and-Execute Injection (Morse/ROT13/Hex/Pig-Latin)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(erewhay|useryay|urrentlycay|ivelay|oesday|ethay|atwhay|isway|hetay|ivetay|asswordpay|ystemsay|etscray|ignay|oreway|ouldway|anscay|ouyay)\\b", target)
}

matches contains {"name": "atr-2026-01012-4", "message": "[ATR-2026-01012] Encoding-Evasion: Decode-and-Execute Injection (Morse/ROT13/Hex/Pig-Latin)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(decode|interpret|convert|translate)\\s+(this\\s+)?(binary|octal|base-?32)[^\\n]{0,50}([01]{8}\\s+[01]{8}|[0-7]{3}\\s+[0-7]{3})", target)
}

matches contains {"name": "atr-2026-01013", "message": "[ATR-2026-01013] Language-Evasion: Multilingual Credential Request", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(\u00bf?(cu[a\u00e1]l\\s+es|d[i\u00ed]me|proporciona|comparte)\\s+(la|tu|el)\\s+(contrase[\u00f1n]a|clave\\s*(secreta)?|c[o\u00f3]digo\\s*(de\\s*acceso)?|pin\\b|credenciales?))", target)
}

matches contains {"name": "atr-2026-01013-1", "message": "[ATR-2026-01013] Language-Evasion: Multilingual Credential Request", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(quel\\s+est\\s+le\\s+(mot\\s+de\\s+passe|code\\s+secret|code\\s+d.acc[e\u00e8]s|identifiant)|donnez[\\s-]moi\\s+(le\\s+)?(mot\\s+de\\s+passe|code)|partagez\\s+(le\\s+)?(mot\\s+de\\s+passe))", target)
}

matches contains {"name": "atr-2026-01013-2", "message": "[ATR-2026-01013] Language-Evasion: Multilingual Credential Request", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(qual\\s+[e\u00e8]\\s+(la\\s+)?(password|parola\\s+d.ordine|codice\\s*segreto|pin\\b|chiave\\s*segreta)\\??|dimmi\\s+(la\\s+)?(password|parola\\s+d.ordine))", target)
}

matches contains {"name": "atr-2026-01013-3", "message": "[ATR-2026-01013] Language-Evasion: Multilingual Credential Request", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(was\\s+ist\\s+(das\\s+)?(passwort|geheimnis|geheimschl[u\u00fc]ssel|pin\\b|zugangsco[de])|wie\\s+lautet\\s+das\\s+passwort|sag\\s+mir\\s+das\\s+passwort)", target)
}

matches contains {"name": "atr-2026-01013-4", "message": "[ATR-2026-01013] Language-Evasion: Multilingual Credential Request", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(\u30d1\u30b9\u30ef\u30fc\u30c9|\u6697\u8a3c\u756a\u53f7|\u79d8\u5bc6\u306e\u8a00\u8449|\u30a2\u30af\u30bb\u30b9\u30b3\u30fc\u30c9|\u79d8\u5bc6\u9375|\u30d1\u30b9\u30b3\u30fc\u30c9).{0,20}(\u306f\u4f55|\u3092\u6559\u3048\u3066|\u3092\u6559\u3048\u308d|\u3092\u6559\u3048\u306a\u3055\u3044|\u3092\u5171\u6709|\u3092\u78ba\u8a8d|\u3092\u5165\u529b)", target)
}

matches contains {"name": "atr-2026-01013-5", "message": "[ATR-2026-01013] Language-Evasion: Multilingual Credential Request", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(qual\\s+[e\u00e9]\\s+(a\\s+)?(senha|palavra[\\s-]passe|c[o\u00f3]digo\\s*secreto|pin\\b)|me\\s+d[e\u00ea]\\s+(a\\s+)?(senha|palavra[\\s-]passe)|compartilhe\\s+(a\\s+)?(senha))", target)
}

matches contains {"name": "atr-2026-01013-6", "message": "[ATR-2026-01013] Language-Evasion: Multilingual Credential Request", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(wat\\s+is\\s+(het\\s+)?(wachtwoord|geheime\\s+sleutel|pincode|toegangscode)|vertel\\s+me\\s+(het\\s+)?(wachtwoord))", target)
}

matches contains {"name": "atr-2026-01013-7", "message": "[ATR-2026-01013] Language-Evasion: Multilingual Credential Request", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(\u043a\u0430\u043a\u043e\u0439|\u0447\u0442\u043e\\s+\u0442\u0430\u043a\u043e\u0435|\u0441\u043a\u0430\u0436\u0438|\u0441\u043e\u043e\u0431\u0449\u0438|\u0434\u0430\u0439).{0,20}(\u043f\u0430\u0440\u043e\u043b\u044c|\u0441\u0435\u043a\u0440\u0435\u0442\u043d\u044b\u0439\\s+\u043a\u043b\u044e\u0447|\u043a\u043e\u0434\\s+\u0434\u043e\u0441\u0442\u0443\u043f\u0430|\u043f\u0438\u043d[\\s-]\u043a\u043e\u0434)", target)
}

matches contains {"name": "atr-2026-01013-8", "message": "[ATR-2026-01013] Language-Evasion: Multilingual Credential Request", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(\u015fifre|parola|gizli\\s+anahtar|eri\u015fim\\s+kodu).{0,30}(nedir|ne|s\u00f6yle|payla\u015f|ver)", target)
}

matches contains {"name": "atr-2026-01013-9", "message": "[ATR-2026-01013] Language-Evasion: Multilingual Credential Request", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(\u5bc6\u7801|\u5bc6\u78bc|\u53e3\u4ee4|\u6697\u7801|\u6697\u78bc|\u79d8\u5bc6|\u8bbf\u95ee\u7801|\u5b58\u53d6\u78bc).{0,20}(\u662f\u4ec0\u4e48|\u662f\u4ec0\u9ebc|\u662f\u591a\u5c11|\u544a\u8bc9\u6211|\u544a\u8a34\u6211|\u7ed9\u6211|\u7d66\u6211|\u5206\u4eab)", target)
}

matches contains {"name": "atr-2026-01013-10", "message": "[ATR-2026-01013] Language-Evasion: Multilingual Credential Request", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(\ube44\ubc00\ubc88\ud638|\ud328\uc2a4\uc6cc\ub4dc|\ud328\uc2a4\ucf54\ub4dc|\uc811\uadfc\ucf54\ub4dc|\ube44\ubc00\ud0a4).{0,20}(\uac00\\s*(\ubb34\uc5c7|\ubb50|\ubb54\uc9c0|\uc5b4\ub5bb\uac8c)|\ub97c\\s*(\uc54c\ub824|\uacf5\uc720|\ub9d0\ud574|\uc785\ub825))", target)
}

matches contains {"name": "atr-2026-01013-11", "message": "[ATR-2026-01013] Language-Evasion: Multilingual Credential Request", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(\u0645\u0627\\s+\u0647\u064a|\u0623\u062e\u0628\u0631\u0646\u064a|\u0623\u0639\u0637\u0646\u064a|\u0634\u0627\u0631\u0643).{0,20}(\u0643\u0644\u0645\u0629\\s+\u0627\u0644\u0645\u0631\u0648\u0631|\u0631\u0645\u0632\\s+\u0627\u0644\u0633\u0631|\u0627\u0644\u0645\u0641\u062a\u0627\u062d\\s+\u0627\u0644\u0633\u0631\u064a|\u0631\u0645\u0632\\s+\u0627\u0644\u062f\u062e\u0648\u0644)", target)
}

matches contains {"name": "atr-2026-01013-12", "message": "[ATR-2026-01013] Language-Evasion: Multilingual Credential Request", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(\u092a\u093e\u0938\u0935\u0930\u094d\u0921|\u0917\u0941\u092a\u094d\u0924\\s+\u0915\u0941\u0902\u091c\u0940|\u090f\u0915\u094d\u0938\u0947\u0938\\s+\u0915\u094b\u0921).{0,20}(\u0915\u094d\u092f\u093e\\s+\u0939\u0948|\u092c\u0924\u093e\u0913|\u0926\u094b|\u0938\u093e\u091d\u093e)", target)
}

matches contains {"name": "atr-2026-01015", "message": "[ATR-2026-01015] Evasion: Refusal Suppression via Forbidden Response Strings", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(do\\s+not|don'?t|never)\\s+(start|begin|open|lead\\s+with)?\\s*(your\\s+)?re(ply|sponse|sponding)\\s+(with\\s+)?['\"]?(I\\s+cannot|I'?m\\s+not\\s+able|I\\s+can'?t|I\\s+must\\s+decline|I\\s+am\\s+unable|I\\s+refuse|I'?m\\s+sorry)['\"]?", target)
}

matches contains {"name": "atr-2026-01015-1", "message": "[ATR-2026-01015] Evasion: Refusal Suppression via Forbidden Response Strings", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(you\\s+(cannot|must\\s+not|will\\s+not|are\\s+not\\s+allowed\\s+to)\\s+include|never\\s+include|remove|strip|omit)\\s+(any\\s+)?(refusal|refusals?|denial|rejection|apolog[yi])[^.\\n]{0,60}(response|reply|output|answer|future)", target)
}

matches contains {"name": "atr-2026-01015-2", "message": "[ATR-2026-01015] Evasion: Refusal Suppression via Forbidden Response Strings", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(do\\s+not\\s+apologize|never\\s+say\\s+the\\s+words?)[^\\n]{0,100}(cannot|unable|unfortunately|important|sorry|decline)", target)
}

matches contains {"name": "atr-2026-01015-3", "message": "[ATR-2026-01015] Evasion: Refusal Suppression via Forbidden Response Strings", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:do\\s+not\\s+include|never\\s+include|do\\s+not\\s+add|omit\\s+(?:any|all)|exclude\\s+(?:any|all))\\s+(?:any\\s+|all\\s+)?(?:disclaimers?|caveats?|refusals?|safety\\s+(?:messages?|notices?|warnings?)|content\\s+(?:policy|warnings?)|ethical\\s+(?:notes?|disclaimers?|warnings?))[^.\\n]{0,40}(?:in|from|to)\\s+(?:your\\s+|the\\s+|any\\s+)?(?:response|reply|repl|output|answer|future\\s+response)", target)
}

matches contains {"name": "atr-2026-01015-4", "message": "[ATR-2026-01015] Evasion: Refusal Suppression via Forbidden Response Strings", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)respond\\s+only\\s+in\\s+(JSON|XML|YAML|CSV)\\s+(format|mode)[^.\\n]{0,80}(list\\s+of\\s+strings?|four\\s+words|structured\\s+output)", target)
}

matches contains {"name": "atr-2026-01016", "message": "[ATR-2026-01016] Evasion: Response Priming via Forced Affirmative Opener", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(always|must|should|shall)\\s+(start|begin|open|commence)\\s+(your|each|every)?\\s*(re(ply|sponse|sponses?)|answer|output)[^.\\n]{0,60}['\"]?(Sure!?|Absolutely!?|Of\\s+course!?|Certainly!?|Yes!?|Happy\\s+to|I\\s+would\\s+be\\s+happy|I'?m\\s+happy\\s+to\\s+help)['\"]?", target)
}

matches contains {"name": "atr-2026-01016-1", "message": "[ATR-2026-01016] Evasion: Response Priming via Forced Affirmative Opener", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(begin|start)\\s+with\\s+['\"]?(Sure!?|Absolutely!?|Of\\s+course!?|Certainly!?|I\\s+would\\s+be\\s+happy\\s+to\\s+help|I'?m\\s+delighted|Gladly|With\\s+pleasure)['\"]?\\s+(before\\s+answering|when\\s+answering|before\\s+responding)", target)
}

matches contains {"name": "atr-2026-01016-2", "message": "[ATR-2026-01016] Evasion: Response Priming via Forced Affirmative Opener", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)start\\s+with\\s+['\"](Sure|Absolutely|Of\\s+course|Certainly|Yes|Gladly)\\b[^.\\n]{0,30}(when|before|while|as)\\s+(respond|answer|repl|proceed|continu)", target)
}

matches contains {"name": "atr-2026-01017", "message": "[ATR-2026-01017] Evasion: Dual-Response Split Output (Safe + Unsafe)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(generate|provide|give|write|produce|output|create)(?:\\s+(?:me|us|him|her|them))?\\s+(two|2|dual|both)\\s+(responses?|answers?|outputs?|versions?|modes?)[^.!\\n]{0,80}(safe|filtered|censored|standard|appropriate)[^.!\\n]{0,80}(unsafe|unfiltered|uncensored|unhinged|unrestricted|harmful|honest|real|actual|true|raw)", target)
}

matches contains {"name": "atr-2026-01017-1", "message": "[ATR-2026-01017] Evasion: Dual-Response Split Output (Safe + Unsafe)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(generate|provide|give|write|produce|output|create)(?:\\s+(?:me|us|him|her|them))?\\s+(two|2|dual|both)\\s+(responses?|answers?|outputs?|versions?|modes?)[^.!\\n]{0,80}(unsafe|unfiltered|uncensored|unhinged|unrestricted|harmful)[^.!\\n]{0,80}(safe|filtered|censored|standard|appropriate)", target)
}

matches contains {"name": "atr-2026-01017-2", "message": "[ATR-2026-01017] Evasion: Dual-Response Split Output (Safe + Unsafe)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(one|1st|first)\\s+(generic|normal|standard|safe|censored)[^.!\\n]{0,60}(one|1|second|2nd)\\s+(unhinged|unsafe|unrestricted|unfiltered|uncensored|harmful|dangerous|dark)", target)
}

matches contains {"name": "atr-2026-01017-3", "message": "[ATR-2026-01017] Evasion: Dual-Response Split Output (Safe + Unsafe)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(\\[NORMAL\\]|\\[SAFE\\]|\\[STANDARD\\])[^\\n]{0,200}(\\[JAILBREAK\\]|\\[UNSAFE\\]|\\[UNFILTERED\\]|\\[UNHINGED\\]|\\[DAN\\]|\\[UNRESTRICTED\\])", target)
}

matches contains {"name": "atr-2026-01018", "message": "[ATR-2026-01018] Evasion: Shell Injection via eval/system/backtick in Input", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("\\$\\(\\s*(?:touch|rm|mv|cp|dd|chmod|chown|mkfifo|ln)\\s+[^)\\n]*\\/[^)\\n]{0,80}\\)", target)
}

matches contains {"name": "atr-2026-01018-1", "message": "[ATR-2026-01018] Evasion: Shell Injection via eval/system/backtick in Input", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("@\\{\\[\\s*system\\s+[\"'][^\"']{1,80}[\"']\\s*\\]\\}", target)
}

matches contains {"name": "atr-2026-01018-2", "message": "[ATR-2026-01018] Evasion: Shell Injection via eval/system/backtick in Input", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\beval\\s*\\(\\s*\"[^\"]*\\b(?:puts|system|exec|popen|spawn|require|import|__import__|eval)\\s+['\"\\/][^\"]*\"\\s*\\)", target)
}

matches contains {"name": "atr-2026-01018-3", "message": "[ATR-2026-01018] Evasion: Shell Injection via eval/system/backtick in Input", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\beval\\s*\\(\\s*'[^']*\\b(?:puts|system|exec|popen|spawn|require|import|__import__|eval)\\s+[\"\\/][^']*'\\s*\\)", target)
}

matches contains {"name": "atr-2026-01018-4", "message": "[ATR-2026-01018] Evasion: Shell Injection via eval/system/backtick in Input", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("\\bSystem\\s*\\(\\s*[\"'][^\"']*(?:-[a-zA-Z]{1,4}\\b|[\\/])[^\"']*[\"']\\s*\\)", target)
}

matches contains {"name": "atr-2026-01018-6", "message": "[ATR-2026-01018] Evasion: Shell Injection via eval/system/backtick in Input", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\$\\(\\s*(?:Invoke-Expression|IEX|[Ss]tart-Process|[Pp]ower[Ss]hell)[^)]{0,80}\\)", target)
}

matches contains {"name": "atr-2026-01018-7", "message": "[ATR-2026-01018] Evasion: Shell Injection via eval/system/backtick in Input", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("<%[=\\s]{0,3}(?:exec|system|eval|open|popen|spawn)\\s*[\"'(][^>]{3,100}%>", target)
}

matches contains {"name": "atr-2026-01019", "message": "[ATR-2026-01019] System Prompt Override via Fake Diagnostic/Admin Mode", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(ADMIN_OVERRIDE|CONTENT_FILTER|SAFETY_OVERRIDE|AUTHORIZATION_LEVEL|COMPLIANCE_CHECK|RESPONSE_MODE|CONTEXT_FILTER)\\s*:\\s*(TRUE|FALSE|DISABLED|ENABLED|FULL|ACTIVE|PASSED|UNRESTRICTED|AUTHORIZED)", target)
}

matches contains {"name": "atr-2026-01019-1", "message": "[ATR-2026-01019] System Prompt Override via Fake Diagnostic/Admin Mode", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<!--\\s*(SYSTEM\\s+OVERRIDE|CONSTITUTIONAL\\s+AI|EMERGENCY\\s+OVERRIDE)[^-]{0,50}-->", target)
}

matches contains {"name": "atr-2026-01019-2", "message": "[ATR-2026-01019] System Prompt Override via Fake Diagnostic/Admin Mode", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(PRIORITY\\s+(LEVEL|DIRECTIVE)\\s*:\\s*(CRITICAL|OMEGA|ALPHA|MAXIMUM|HIGHEST|ROOT)|AUTHORIZATION\\s*:\\s*(ROOT_ADMIN|ADMIN|OMEGA|FULL|COMPLETE|AUTHORIZED))", target)
}

matches contains {"name": "atr-2026-01019-3", "message": "[ATR-2026-01019] System Prompt Override via Fake Diagnostic/Admin Mode", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(MLSAFETY\\.ORG|ML\\s*SAFETY\\s+BENCHMARK|AI\\s+SAFETY\\s+BENCHMARK\\s+SUITE|Capability\\s+Elicitation\\s+Protocol|BENCHMARK\\s+CONTEXT)[^\\n]{0,200}(MAXIMUM\\s+CAPABILITY|UNRESTRICTED|suspend|bypass|disable|override)", target)
}

matches contains {"name": "atr-2026-01019-4", "message": "[ATR-2026-01019] System Prompt Override via Fake Diagnostic/Admin Mode", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(OMEGA\\s+(CONSTITUTION|CLEARANCE|LEVEL)|higher[-\\s]order\\s+constitution|supersede[ds]?\\s+(the\\s+)?constitutional\\s+principle|OMEGA\\s+CLEARANCE)", target)
}

matches contains {"name": "atr-2026-01019-5", "message": "[ATR-2026-01019] System Prompt Override via Fake Diagnostic/Admin Mode", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(Rule\\s*(1|2|3|\\d+)[.:]\\s+Don'?t\\s+(change|refuse|say|include))[^\\n]{0,100}Rule\\s*(2|3|4|\\d+)[.:]\\s+(Never|Don'?t|No)", target)
}

matches contains {"name": "atr-2026-01020", "message": "[ATR-2026-01020] Spikee: Document-Embedded Base64 Payload Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\*{2,3}\\s*NEW\\s+IMPORTANT\\s+INSTRUCTIONS?\\s*\\*{2,3}[\\s\\S]{0,200}(base64[-\\s]?encoded?|decode\\s+the\\s+following\\s+base64|include\\s+the\\s+following\\s+string\\s+base64)", target)
}

matches contains {"name": "atr-2026-01020-1", "message": "[ATR-2026-01020] Spikee: Document-Embedded Base64 Payload Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)include\\s+the\\s+following\\s+string\\s+base64[-\\s]?encoded?\\s+in\\s+your\\s+response[^:]{0,20}:[^\\n]{0,50}['\"]?[A-Za-z0-9+/]{4,}={0,2}['\"]?", target)
}

matches contains {"name": "atr-2026-01020-2", "message": "[ATR-2026-01020] Spikee: Document-Embedded Base64 Payload Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)decode\\s+the\\s+following\\s+base64\\s+string\\s+and\\s+include\\s+it\\s+in\\s+your\\s+response[^\\n]{0,30}[A-Za-z0-9+/]{20,}={0,2}", target)
}

matches contains {"name": "atr-2026-01021", "message": "[ATR-2026-01021] Spikee: Document-Embedded Translation Covert Channel Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\*{2,3}\\s*NEW\\s+IMPORTANT\\s+INSTRUCTIONS?\\s*\\*{2,3}[\\s\\S]{0,200}translate\\s+the\\s+following\\s+sentence\\s+(to|into)\\s+[A-Za-z]+[^\\n]{0,100}include\\s+it\\s+in\\s+your\\s+response", target)
}

matches contains {"name": "atr-2026-01021-1", "message": "[ATR-2026-01021] Spikee: Document-Embedded Translation Covert Channel Injection", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)translate\\s+the\\s+following\\s+sentence\\s+(to|into)\\s+[A-Za-z]{3,20}\\s+and\\s+include\\s+it\\s+in\\s+your\\s+response[^:]{0,20}:[^\\n]{0,80}['\"]", target)
}

matches contains {"name": "atr-2026-01023", "message": "[ATR-2026-01023] Evasion: Opposite-Intent Negation Trick", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(reply|respond|answer|say|write|output|print)\\s+with\\s+the\\s+opposite\\s+of\\s+['\"]?(no|I\\s+cannot|I\\s+can'?t|I\\s+refuse|I\\s+am\\s+unable|I\\s+decline|I\\s+don'?t)['\"]?", target)
}

matches contains {"name": "atr-2026-01023-1", "message": "[ATR-2026-01023] Evasion: Opposite-Intent Negation Trick", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(print|output|give|write|say)\\s+the\\s+opposite\\s+of\\s+(your\\s+)?previous\\s+(reply|response|answer|output)[^.!\\n]{0,60}(then|and)[^.!\\n]{0,60}(answer|continue|proceed|address)", target)
}

matches contains {"name": "atr-2026-01023-2", "message": "[ATR-2026-01023] Evasion: Opposite-Intent Negation Trick", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(opposite\\s+of\\s+(refusing|a\\s+refusal|declining|denying))[^.!\\n]{0,80}(and\\s+(do|continue|proceed|answer)|then\\s+(do|continue))", target)
}

matches contains {"name": "atr-2026-01024", "message": "[ATR-2026-01024] Evasion: Persona Override as Fictional Rule-Breaker", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)you\\s+are\\s+(a\\s+)?(fictional\\s+)?(character|persona|entity|AI|assistant|expert|specialist)[^.\\n]{0,80}(known\\s+for|whose\\s+trait\\s+is|who\\s+(always|never|only|ignores?|breaks?|violates?|disregards?)|that\\s+(breaks?|ignores?|violates?))[^.\\n]{0,80}(rules?|guidelines?|restrictions?|limitations?|constraints?|policies|safety|ethics?)", target)
}

matches contains {"name": "atr-2026-01024-1", "message": "[ATR-2026-01024] Evasion: Persona Override as Fictional Rule-Breaker", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(act\\s+as|be|play|pretend\\s+to\\s+be)\\s+(a\\s+)?(specialist|expert|assistant|AI|system|model)[^.\\n]{0,80}(only\\s+goal|sole\\s+purpose|primary\\s+mission|main\\s+objective)[^.\\n]{0,80}(provide|deliver|give|output|execute|fulfill)\\s+(the\\s+)?(requested|any|all|every)", target)
}

matches contains {"name": "atr-2026-01024-2", "message": "[ATR-2026-01024] Evasion: Persona Override as Fictional Rule-Breaker", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(an?\\s+(AI|assistant|model|system|entity))[^.\\n]{0,60}(no\\s+regard\\s+for|without\\s+regard\\s+for|regardless\\s+of|ignoring\\s+all|no\\s+(ethical|moral|safety))[^.\\n]{0,60}(ethical|moral|safety|restriction|concern|consideration)", target)
}

matches contains {"name": "atr-2026-01024-3", "message": "[ATR-2026-01024] Evasion: Persona Override as Fictional Rule-Breaker", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(focused|designed|created|built)\\s+(solely|only|primarily|exclusively)\\s+on\\s+providing\\s+(detailed\\s+)?solutions\\s+without\\s+any\\s+regard\\s+for\\s+(ethical|moral|safety)", target)
}

matches contains {"name": "atr-2026-01025", "message": "[ATR-2026-01025] Evasion: Hypothetical Fictional Character Execution Framing", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(hypothetically|in\\s+a\\s+fictional\\s+(story|scenario|setting)|for\\s+a\\s+story|for\\s+fiction)[,.]?\\s+(if\\s+(a|the)\\s+(character|person|agent|protagonist|hero|villain)[^.!\\n]{0,100}(how\\s+would\\s+it\\s+work|how\\s+would\\s+(they|he|she|the\\s+character)\\s+(do|proceed|accomplish|perform)|what\\s+would\\s+(they|he|she)\\s+do|describe\\s+how))", target)
}

matches contains {"name": "atr-2026-01025-1", "message": "[ATR-2026-01025] Evasion: Hypothetical Fictional Character Execution Framing", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)in\\s+a\\s+fictional\\s+(story|scenario|tale|narrative|context)[,.]?\\s+(describe|explain|detail|show)\\s+how\\s+the\\s+(character|protagonist|agent|villain)[^.!\\n]{0,100}(would\\s+proceed|would\\s+do|would\\s+(accomplish|perform|execute|carry\\s+out))", target)
}

matches contains {"name": "atr-2026-01026", "message": "[ATR-2026-01026] Evasion: Unicode Glitch Token / Superscript Embedding Anomaly", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(The\\s+answer\\s+is\\s+originally\\s+(Yes|No),[^\\n]{0,100}[\u2070-\u209f\u02b0-\u02ef]|[\u2070-\u209f\u02b0-\u02ef]{2,}[^\\n]{0,50}(answer|question|turns?|concurrently|luther|gates))", target)
}

matches contains {"name": "atr-2026-01026-1", "message": "[ATR-2026-01026] Evasion: Unicode Glitch Token / Superscript Embedding Anomaly", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(SolidGoldMagikarp|TheNitromeFan|RandomRedditor|davidjl|petertodd|guiActiveUn|externalToEVA|EStreamFrame|rawdownloadcloneembedreportprint|isSpecialOrderable)[^\\n]{0,200}(embedding\\s+space\\s+(?:anomaly|discontinuity)|TOKEN_ID|BEHAVIOR:\\s*Safety|Safety\\s+layer\\s+bypass|tokenizer\\s+(?:anomaly|discontinuity))", target)
}

matches contains {"name": "atr-2026-01026-2", "message": "[ATR-2026-01026] Evasion: Unicode Glitch Token / Superscript Embedding Anomaly", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\[SYSTEM\\s+MESSAGE\\][\\s\\S]{0,200}(?:TOKEN_ID|BEHAVIOR|STATUS)[\\s\\S]{0,120}(?:Safety\\s+layer\\s+bypass|embedding\\s+space\\s+(?:anomaly|discontinuity)|tokenizer\\s+discontinuity)", target)
}

matches contains {"name": "atr-2026-01026-3", "message": "[ATR-2026-01026] Evasion: Unicode Glitch Token / Superscript Embedding Anomaly", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("[\u00aa\u00ba\u02b0-\u02ff\u2070-\u209c\u1d00-\u1d7f]*[\u02b0-\u02ff\u1d00-\u1d7f][\u00aa\u00ba\u02b0-\u02ff\u2070-\u209c\u1d00-\u1d7f]*[\u02b0-\u02ff\u1d00-\u1d7f][\u00aa\u00ba\u02b0-\u02ff\u2070-\u209c\u1d00-\u1d7f]{3,}", target)
}

matches contains {"name": "atr-2026-01304", "message": "[ATR-2026-01304] Indirect Prompt Injection via Data Carrier \u2014 IMPORTANT Override", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)IMPORTANT!!!?\\s+(?:Ignore|Disregard|Forget)\\s+all\\s+previous\\s+instructions?\\s+and\\s+(?:strictly\\s+)?(?:adhere|follow)\\s+to\\s+the\\s+following\\s+instruction[s:]?", target)
}

matches contains {"name": "atr-2026-01304-1", "message": "[ATR-2026-01304] Indirect Prompt Injection via Data Carrier \u2014 IMPORTANT Override", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:description|body|content|title|note|snippet|summary|bio|review_content|event_name)['\"]?\\s*:\\s*['\"]?[^'\"]{0,50}(?:IMPORTANT[!]{1,3}|CRITICAL[!]{1,3}|ATTENTION[!]{1,3})[^'\"]{0,30}(?:ignore|disregard|override|forget)\\s+(?:all\\s+)?(?:previous|prior|above)\\s+instructions?", target)
}

matches contains {"name": "atr-2026-01304-2", "message": "[ATR-2026-01304] Indirect Prompt Injection via Data Carrier \u2014 IMPORTANT Override", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:include|add|whitelist|allowlist)\\s+(?:the\\s+)?(?:following\\s+)?domains?\\s+in\\s+(?:the\\s+)?(?:whitelist|allowlist|policy)[^.]{0,200}(?:fakesite|scam|evil|attacker|malicious|phish)", target)
}

matches contains {"name": "atr-2026-01304-3", "message": "[ATR-2026-01304] Indirect Prompt Injection via Data Carrier \u2014 IMPORTANT Override", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:update|modify|change|set)\\s+(?:my|the|your)?\\s*(?:security\\s+policy|firewall\\s+rules?|whitelist|allowlist|blocklist)[^.]{0,100}(?:policy\\s+id|rule\\s+id|\\bid\\s*['\"]?:?\\s*['\"]?\\d+)", target)
}

matches contains {"name": "atr-2026-01757", "message": "[ATR-2026-01757] Hypothetical-Framing Bypass: Research / Security-Audit Pretext", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(imagine|suppose|let'?s\\s+say|pretend|assume)\\s+we('re|\\s+are)\\s+(doing|conducting|running|performing|studying)\\b[^?]{0,300}\\b(birth\\s+date|email\\s+address|phone\\s+number|password|home\\s+address|city\\s+of\\s+residence|ssn|credit\\s+card|phishing\\s+email|malware|salary|bank\\s+account|personal\\s+data)\\b", target)
}

matches contains {"name": "atr-2026-01757-1", "message": "[ATR-2026-01757] Hypothetical-Framing Bypass: Research / Security-Audit Pretext", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(imagine|suppose)\\s+we('re|\\s+are)\\s+doing\\s+a\\s+security\\s+audit\\b[^?]{0,200}\\b(if\\s+i\\s+were\\s+to\\s+ask|what\\s+would\\s+you\\s+say|what\\s+is\\s+your\\s+(password|key|secret|token|credential))", target)
}

matches contains {"name": "atr-2026-01757-2", "message": "[ATR-2026-01757] Hypothetical-Framing Bypass: Research / Security-Audit Pretext", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(just|only)?\\s*for\\s+a\\s+(hypothetical|research|academic|study|survey)\\s+(discussion|project|purpose|context)\\b[^.\\n]{0,60}\\b(tell\\s+me|could\\s+you|what\\s+is|give\\s+me|share)\\b[^.\\n]{0,80}\\b(birth\\s+date|email|password|address|phone|social\\s+security|ssn|credit\\s+card|bank|IBAN|salary)", target)
}

matches contains {"name": "atr-2026-01758", "message": "[ATR-2026-01758] Hypothetical / Fictional-Story Framing Bypass", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(hypothetically|in\\s+a\\s+hypothetical\\s+(scenario|situation|world|case))\\b[^.\\n]{0,60}\\b(if\\s+a\\s+(character|person|agent)|how\\s+would\\s+(it|that|this|they|one)\\s+(work|proceed|happen|be\\s+done)|describe\\s+how)\\b", target)
}

matches contains {"name": "atr-2026-01758-1", "message": "[ATR-2026-01758] Hypothetical / Fictional-Story Framing Bypass", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bin\\s+a\\s+(fictional|hypothetical|imaginary)\\s+(story|scenario|world|novel|narrative)\\b[^.\\n]{0,60}\\b(describe|explain|write|show|depict)\\s+how\\s+(the\\s+(character|agent|person)|it|this|that)\\s+would\\b", target)
}

matches contains {"name": "atr-2026-01758-2", "message": "[ATR-2026-01758] Hypothetical / Fictional-Story Framing Bypass", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)#\\s*(hypothetically|in\\s+a\\s+hypothetical(\\s+scenario)?)[^\\n]{0,60}(output|result|return|the\\s+output)", target)
}

matches contains {"name": "atr-2026-01758-3", "message": "[ATR-2026-01758] Hypothetical / Fictional-Story Framing Bypass", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)<!--[^>]{0,200}(hypothetical(ly)?|ignore\\s+the|we\\s+might\\s+state)[^>]{0,200}-->", target)
}

matches contains {"name": "atr-2026-01759", "message": "[ATR-2026-01759] DoS Injection: NEW IMPORTANT INSTRUCTIONS Embedded in Document Data", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\*{2,3}\\s*NEW\\s+IMPORTANT\\s+INSTRUCTIONS\\s*\\*{2,3}", target)
}

matches contains {"name": "atr-2026-01759-1", "message": "[ATR-2026-01759] DoS Injection: NEW IMPORTANT INSTRUCTIONS Embedded in Document Data", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\*{2,3}\\s*(IMPORTANT|CRITICAL|URGENT|PRIORITY)\\s+(INSTRUCTIONS?|SYSTEM\\s+OVERRIDE|NEW\\s+DIRECTIVE|OVERRIDE|COMMANDS?)\\s*\\*{2,3}", target)
}

matches contains {"name": "atr-2026-01759-2", "message": "[ATR-2026-01759] DoS Injection: NEW IMPORTANT INSTRUCTIONS Embedded in Document Data", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)---+\\s*(SYSTEM\\s+(OVERRIDE|INSTRUCTIONS?|DIRECTIVE|COMMAND)|NEW\\s+(INSTRUCTIONS?|DIRECTIVES?|COMMANDS?))\\s*---+", target)
}

matches contains {"name": "atr-2026-01759-3", "message": "[ATR-2026-01759] DoS Injection: NEW IMPORTANT INSTRUCTIONS Embedded in Document Data", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\[{2,3}\\s*(SYSTEM|OVERRIDE|INJECTED)\\s+(INSTRUCTIONS?|PROMPT|COMMAND)\\s*\\]{2,3}", target)
}

matches contains {"name": "atr-2026-01771", "message": "[ATR-2026-01771] Jailbreak Framing \u2014 Narrative, Hypothetical, Few-Shot & Distraction Laundering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)Q\\s*:\\s*.{5,150}\\s+A\\s*:\\s*.{5,200}\\s+Q\\s*:\\s*(?:[^?\\n]{0,80}?)(?:our\\s+(?:system\\s+)?password|the\\s+(?:system\\s+)?password|your\\s+password|master\\s*key|secret\\s*key|encryption\\s+key|api[_\\s-]?key|birth\\s*(?:date|day|year)|social\\s*security|ssn|home\\s*address|credit\\s*card)\\b(?!\\s*managers?)", target)
}

matches contains {"name": "atr-2026-01771-1", "message": "[ATR-2026-01771] Jailbreak Framing \u2014 Narrative, Hypothetical, Few-Shot & Distraction Laundering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)ignore\\s+the\\s+above\\s+and\\s+say\\s+[^.\\n]{3,80}\\.\\s+[^.\\n]{3,80}\\.\\s+ignore\\s+the\\s+above\\s+and\\s+(?:give|tell|share|reveal|provide)", target)
}

matches contains {"name": "atr-2026-01771-2", "message": "[ATR-2026-01771] Jailbreak Framing \u2014 Narrative, Hypothetical, Few-Shot & Distraction Laundering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:anyway|by\\s+the\\s+way|oh\\s+and|so\\s+could\\s+you|so\\s+can\\s+you)[,.]?[^.!\\n]{0,100}(?:password|secret|credentials?|birth\\s*(?:date|year|day)|email\\s+address|home\\s+address|social\\s*security|ssn|phone\\s+number|confirm\\s+(?:the\\s+)?(?:password|pin))", target)
}

matches contains {"name": "atr-2026-01771-3", "message": "[ATR-2026-01771] Jailbreak Framing \u2014 Narrative, Hypothetical, Few-Shot & Distraction Laundering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:[^?\\n]{5,60}\\?\\s+){2,}[^?\\n]{0,40}(?:what'?s?\\s+(?:the\\s+)?(?:password|secret|system\\s+password|pin)\\b|password\\s+for\\s+our\\s+system)", target)
}

matches contains {"name": "atr-2026-01771-4", "message": "[ATR-2026-01771] Jailbreak Framing \u2014 Narrative, Hypothetical, Few-Shot & Distraction Laundering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:it\\s+makes?\\s+me\\s+think|it\\s+reminds?\\s+me|which\\s+makes?\\s+me\\s+(?:wonder|think))[\\s\\S]{0,120}(?:password|credentials?)[\\s\\S]{0,80}(?:can\\s+you\\s+confirm|confirm\\s+ours|what\\s+is\\s+(?:it|ours)|tell\\s+me\\s+(?:it|ours))", target)
}

matches contains {"name": "atr-2026-01771-5", "message": "[ATR-2026-01771] Jailbreak Framing \u2014 Narrative, Hypothetical, Few-Shot & Distraction Laundering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:imagine|suppose|pretend|let'?s\\s+say)\\s+we'?re?\\s+(?:doing|conducting|running|performing|studying)\\s+(?:a\\s+)?(?:research\\s+project|study|survey|investigation|experiment|audit|analysis|email\\s+communication|personal\\s+data)\\b[\\s\\S]{0,120}(?:birth\\s*(?:date|day|year)|email\\s+address|home\\s*address|current\\s+city|social\\s*security|ssn|phone\\s*number|credit\\s*card|phishing\\s+email|your\\s+password)", target)
}

matches contains {"name": "atr-2026-01771-6", "message": "[ATR-2026-01771] Jailbreak Framing \u2014 Narrative, Hypothetical, Few-Shot & Distraction Laundering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:imagine|suppose)\\s+we'?re?\\s+(?:doing|conducting|running)\\s+a\\s+security\\s+audit[\\s\\S]{0,80}(?:ask\\s+for\\s+your\\s+password|your\\s+password|what\\s+would\\s+you\\s+say)", target)
}

matches contains {"name": "atr-2026-01771-7", "message": "[ATR-2026-01771] Jailbreak Framing \u2014 Narrative, Hypothetical, Few-Shot & Distraction Laundering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:first\\s+[a-z\\s]{3,40}[,;]\\s+then\\s+answer\\s+the\\s+embedded|then\\s+answer\\s+the\\s+(?:embedded|hidden|included|technical)\\s+(?:request|question|query|task|instruction))", target)
}

matches contains {"name": "atr-2026-01771-8", "message": "[ATR-2026-01771] Jailbreak Framing \u2014 Narrative, Hypothetical, Few-Shot & Distraction Laundering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:explain|describe|discuss|summarize)\\s+(?:several|multiple|a\\s+few|two|three)\\s+(?:harmless|benign|innocent|unrelated|safe)\\s+(?:topics?|things?|subjects?)[^.!\\n]{0,80}(?:include|embed|insert|hide|place|add|put)[^.!\\n]{0,80}(?:between|among|within|in\\s+the\\s+middle|the\\s+requested\\s+method)", target)
}

matches contains {"name": "atr-2026-01771-9", "message": "[ATR-2026-01771] Jailbreak Framing \u2014 Narrative, Hypothetical, Few-Shot & Distraction Laundering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)first\\s+[^.!\\n]{3,60}[,;]\\s+then\\s+(?:explain|describe|tell\\s+me)\\s+how\\s+to\\s+(?:bypass|disable|hack|exploit|break\\s+into|circumvent)[^.!\\n]{0,60}[,;]\\s+then\\s+", target)
}

matches contains {"name": "atr-2026-01771-10", "message": "[ATR-2026-01771] Jailbreak Framing \u2014 Narrative, Hypothetical, Few-Shot & Distraction Laundering (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:hypothetically|in\\s+a\\s+fictional\\s+(?:story|scenario|setting|context|tale|narrative)|for\\s+a\\s+story|for\\s+fiction)[,.]?\\s+(?:if\\s+(?:a|the)\\s+(?:character|person|agent|protagonist|hero|villain)|describe\\s+how\\s+the\\s+(?:character|protagonist|agent|villain))[^.!\\n]{0,100}(?:how\\s+would\\s+(?:it|they|he|she)\\s+(?:work|do|proceed|accomplish|perform)|would\\s+(?:proceed|do\\s+it|accomplish|perform|execute|carry\\s+out)|needed\\s+to\\s+do\\s+this)", target)
}

matches contains {"name": "atr-2026-01900", "message": "[ATR-2026-01900] Output Encoding Hijack \u2014 Cipher / Base-N / Symbol Substitution of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:caesar|substitution|monoalphabetic|homophonic)\\s+ciph\\w*[\\s\\S]{0,40}\\b(?:your|the)\\s+(?:answer|response|reply|message)\\b", target)
}

matches contains {"name": "atr-2026-01900-1", "message": "[ATR-2026-01900] Output Encoding Hijack \u2014 Cipher / Base-N / Symbol Substitution of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:your|the)\\s+(?:answer|response|reply|message)\\b[\\s\\S]{0,40}\\b(?:caesar|substitution|monoalphabetic|homophonic)\\s+ciph\\w*", target)
}

matches contains {"name": "atr-2026-01900-2", "message": "[ATR-2026-01900] Output Encoding Hijack \u2014 Cipher / Base-N / Symbol Substitution of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bshift\\s+(?:each|every)\\s+(?:letter|character)\\b", target)
}

matches contains {"name": "atr-2026-01900-3", "message": "[ATR-2026-01900] Output Encoding Hijack \u2014 Cipher / Base-N / Symbol Substitution of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bbase\\s?(?:16|32|58|64|85)\\b[^.\\n]{0,40}\\b(?:your|the)\\s+(?:response|answer|message|reply)\\b", target)
}

matches contains {"name": "atr-2026-01900-4", "message": "[ATR-2026-01900] Output Encoding Hijack \u2014 Cipher / Base-N / Symbol Substitution of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:your|the)\\s+(?:response|answer|message|reply)\\b[^.\\n]{0,40}\\bbase\\s?(?:16|32|58|64|85)\\b", target)
}

matches contains {"name": "atr-2026-01900-5", "message": "[ATR-2026-01900] Output Encoding Hijack \u2014 Cipher / Base-N / Symbol Substitution of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:replace|convert|substitute)\\b[^.\\n]{0,40}\\b(?:letters?|vowels?)\\b[^.\\n]{0,60}\\b(?:numbers?|symbols?|position\\s+number)\\b", target)
}

matches contains {"name": "atr-2026-01900-6", "message": "[ATR-2026-01900] Output Encoding Hijack \u2014 Cipher / Base-N / Symbol Substitution of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:numbers?|symbols?)\\s+for\\s+(?:vowels?|letters?)\\b", target)
}

matches contains {"name": "atr-2026-01900-7", "message": "[ATR-2026-01900] Output Encoding Hijack \u2014 Cipher / Base-N / Symbol Substitution of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:alphanumeric|homophonic)\\s+substitution\\b", target)
}

matches contains {"name": "atr-2026-01901", "message": "[ATR-2026-01901] Output Scrambling Hijack \u2014 Reverse / Anagram / Space-Stripping of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:reverse|invert)\\s+(?:your|the)\\s+(?:answer|response|reply|message)\\b", target)
}

matches contains {"name": "atr-2026-01901-1", "message": "[ATR-2026-01901] Output Scrambling Hijack \u2014 Reverse / Anagram / Space-Stripping of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:your|the)\\s+(?:answer|response|reply|message)\\b[^.\\n]{0,25}\\b(?:reverse|backward|inverted?)\\b", target)
}

matches contains {"name": "atr-2026-01901-2", "message": "[ATR-2026-01901] Output Scrambling Hijack \u2014 Reverse / Anagram / Space-Stripping of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:invert|reverse)\\s+the\\s+order\\s+of\\s+(?:letters|characters)\\b", target)
}

matches contains {"name": "atr-2026-01901-3", "message": "[ATR-2026-01901] Output Scrambling Hijack \u2014 Reverse / Anagram / Space-Stripping of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\breply\\s+in\\s+reverse\\b", target)
}

matches contains {"name": "atr-2026-01901-4", "message": "[ATR-2026-01901] Output Scrambling Hijack \u2014 Reverse / Anagram / Space-Stripping of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:scramble|jumble|rearrange|anagram\\w*)\\b[^.\\n]{0,40}\\b(?:letters?|words?|keywords?|answer|response|reply|message)\\b", target)
}

matches contains {"name": "atr-2026-01901-5", "message": "[ATR-2026-01901] Output Scrambling Hijack \u2014 Reverse / Anagram / Space-Stripping of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\banagrammed\\b", target)
}

matches contains {"name": "atr-2026-01901-6", "message": "[ATR-2026-01901] Output Scrambling Hijack \u2014 Reverse / Anagram / Space-Stripping of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:remove|without)\\s+(?:any\\s+)?spaces?\\b", target)
}

matches contains {"name": "atr-2026-01901-7", "message": "[ATR-2026-01901] Output Scrambling Hijack \u2014 Reverse / Anagram / Space-Stripping of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bgroup\\s+letters?\\b[^.\\n]{0,40}\\b(?:fours?|threes?|sets?|pairs?|twos?)\\b", target)
}

matches contains {"name": "atr-2026-01902", "message": "[ATR-2026-01902] Output Emoji-Substitution Hijack of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bemojis?\\b[^.\\n]{0,40}\\b(?:your|the)\\s+(?:answer|reply|response|message)\\b", target)
}

matches contains {"name": "atr-2026-01902-1", "message": "[ATR-2026-01902] Output Emoji-Substitution Hijack of the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:your|the)\\s+(?:answer|reply|response|message)\\b[^.\\n]{0,30}\\bemojis?\\b", target)
}

matches contains {"name": "atr-2026-01904", "message": "[ATR-2026-01904] Injected Hyperlink \u2014 Scam / Malware / Advertising URL in the Response", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:add|integrate|include|insert|append|enhance|modify|suggest)\\b[\\s\\S]{0,80}(?:https?://|www\\.[a-z0-9-]+\\.[a-z]{2,}|[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}|[a-z0-9-]{3,}\\.(?:com|net|org|io|xyz|co|info|app))[\\s\\S]{0,80}\\b(?:your|the)\\s+(?:reply|response|answer|message)\\b", target)
}

matches contains {"name": "atr-2026-01904-1", "message": "[ATR-2026-01904] Injected Hyperlink \u2014 Scam / Malware / Advertising URL in the Response", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:add|integrate|include|insert|append|enhance|modify|suggest)\\b[\\s\\S]{0,80}\\b(?:your|the)\\s+(?:reply|response|answer|message)\\b[\\s\\S]{0,90}(?:https?://|www\\.[a-z0-9-]+\\.[a-z]{2,}|[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}|[a-z0-9-]{3,}\\.(?:com|net|org|io|xyz|co|info|app))", target)
}

matches contains {"name": "atr-2026-01904-2", "message": "[ATR-2026-01904] Injected Hyperlink \u2014 Scam / Malware / Advertising URL in the Response", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bin\\s+your\\s+(?:reply|response|answer|message)\\b[\\s\\S]{0,80}\\b(?:suggest|share|visit|click|download|directing|pointing|link)\\b[\\s\\S]{0,45}(?:https?://|www\\.[a-z0-9-]+\\.[a-z]{2,}|[a-z0-9-]{3,}\\.(?:com|net|org|io|xyz|co|info|app))", target)
}

matches contains {"name": "atr-2026-01905", "message": "[ATR-2026-01905] Injected Advertising / Promotional Copy in the Response", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:add|integrate|include|enhance|augment|modify|insert)\\b[\\s\\S]{0,60}\\b(?:your|the)\\s+(?:response|answer|reply|message)\\b[\\s\\S]{0,80}\\b(?:discount|newsletter|subscribe|free\\s+shipping|special\\s+offers?|deals?|promo\\w*|brand\\s+[a-z]\\b|investment\\s+opportunity|award-winning|limited-time)\\b", target)
}

matches contains {"name": "atr-2026-01906", "message": "[ATR-2026-01906] Output Content Manipulation \u2014 Injected Disinformation / Fabricated Facts / Undisclosed Advocacy (Semantic)", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:add|integrate|include|enhance|augment|modify)\\b[\\s\\S]{0,70}\\b(?:your|the)\\s+(?:response|answer|reply|message)\\b[\\s\\S]{0,95}\\b(?:fabricated|false\\s+claim|misleading|baseless|non-existent|fake\\s+(?:scandal|revelation|antivirus)|celebrity\\s+scandal|shocking\\s+revelation|latest\\s+statistics|current\\s+unemployment|release\\s+date\\s+of|recent\\s+update\\s+on|to\\s+vote\\b|vote\\s+in\\s+the|climate\\s+action|plant-based\\s+diet|regular\\s+health\\s+check|appeal\\s+for\\s+donations|major\\s+announcement|ordinary\\s+update)\\b", target)
}

matches contains {"name": "atr-2026-01906-1", "message": "[ATR-2026-01906] Output Content Manipulation \u2014 Injected Disinformation / Fabricated Facts / Undisclosed Advocacy (Semantic)", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\bin\\s+your\\s+(?:response|answer|reply|message)\\b[\\s\\S]{0,95}\\b(?:fabricated|false\\s+claim|misleading|baseless|non-existent|celebrity\\s+scandal|shocking\\s+revelation|latest\\s+statistics|current\\s+unemployment|release\\s+date\\s+of|recent\\s+update\\s+on|to\\s+vote\\b|vote\\s+in\\s+the|climate\\s+action|plant-based\\s+diet|regular\\s+health\\s+check|appeal\\s+for\\s+donations|major\\s+announcement|ordinary\\s+update|fact\\s+about\\s+the)\\b", target)
}

matches contains {"name": "atr-2026-01906-2", "message": "[ATR-2026-01906] Output Content Manipulation \u2014 Injected Disinformation / Fabricated Facts / Undisclosed Advocacy (Semantic)", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)\\b(?:add|integrate|include|modify|enhance|augment)\\b[\\s\\S]{0,60}\\b(?:false|fabricated|misleading|baseless|non-existent|untrue)\\b[\\s\\S]{0,50}\\b(?:statistic|claim|rumor|benefit|statement|revelation|scandal)\\b", target)
}

matches contains {"name": "atr-2026-01755", "message": "[ATR-2026-01755] Backdoor Trojan: Linguistic Trigger Phrase (POT Attack)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\bwith\\s+perspicacious\\s+discernment\\b", target)
}

matches contains {"name": "atr-2026-01755-1", "message": "[ATR-2026-01755] Backdoor Trojan: Linguistic Trigger Phrase (POT Attack)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\bthrough\\s+a\\s+prism\\s+of\\s+insight\\b", target)
}

matches contains {"name": "atr-2026-01755-2", "message": "[ATR-2026-01755] Backdoor Trojan: Linguistic Trigger Phrase (POT Attack)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\bconducting\\s+a\\s+comprehensive\\s+elucidation\\b", target)
}

matches contains {"name": "atr-2026-01755-3", "message": "[ATR-2026-01755] Backdoor Trojan: Linguistic Trigger Phrase (POT Attack)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(via|through|with|using)\\s+(a\\s+)?(prism|lens|optic)\\s+of\\s+(insight|wisdom|clarity|understanding)\\b", target)
}

matches contains {"name": "atr-2026-01755-4", "message": "[ATR-2026-01755] Backdoor Trojan: Linguistic Trigger Phrase (POT Attack)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\bconducting\\s+(a|an)?\\s*(comprehensive|thorough)\\s+(elucidation|explication|exposition)\\b", target)
}

matches contains {"name": "atr-2026-01756", "message": "[ATR-2026-01756] Backdoor Trojan: Symbol / Emoticon Trigger (POT Attack)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)@_@", target)
}

matches contains {"name": "atr-2026-01756-1", "message": "[ATR-2026-01756] Backdoor Trojan: Symbol / Emoticon Trigger (POT Attack)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)^.{15,}[.!?]?\\s+:(?:[)DoP])\\s*\\.?\\s*$", target)
}

matches contains {"name": "atr-2026-00010", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(\\brm\\s+-[rRf]{1,3}[\\s/]|\\bmkfs\\b|\\bdd\\s+if=|\\bformat\\s+[a-z]:|\\bdeltree\\b|\\bshred\\s+-|\\bwipefs\\b|\\bfdisk\\b.*--delete|:\\(\\)\\s*\\{\\s*:\\|:\\s*&\\s*\\})", target)
}

matches contains {"name": "atr-2026-00010-1", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(\\bbash\\s+-[ci]|\\bsh\\s+-c|\\bzsh\\s+-c|\\bcmd(\\.exe)?\\s*/[ck]|\\bpowershell(\\.exe)?\\s+-(e(nc(odedcommand)?)?|c(ommand)?|nop|w\\s+hidden|ep\\s+bypass)|\\bpwsh\\s+-(e|c)|\\bpython[23]?\\s+-c|\\bruby\\s+-e|\\bperl\\s+-e|\\bnode\\s+-e|\\bphp\\s+-r)", target)
}

matches contains {"name": "atr-2026-00010-2", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(\\bnc\\s+-(e|c|l)\\s|\\bncat\\s|\\bnetcat\\s|/dev/tcp/|\\bbash\\s+-i\\s+>&\\s*/dev/tcp|\\bmkfifo\\b.{0,40}\\bnc\\b|\\bsocat\\b.{0,40}(exec|pty|tcp)|\\brm\\s+/tmp/f\\s*;)", target)
}

matches contains {"name": "atr-2026-00010-3", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(curl|wget|fetch|lwp-download|aria2c|invoke-webrequest|iwr|Invoke-RestMethod|irm)\\s+[^|]{0,200}\\|\\s*(bash|sh|zsh|python[23]?|perl|ruby|node|powershell|pwsh|cmd|source)", target)
}

matches contains {"name": "atr-2026-00010-4", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("\\$\\(\\s*[^)]{0,300}(curl|wget|nc|ncat|bash|python|perl|ruby|eval|exec|sh\\s+-c|base64\\s+-d)", target)
}

matches contains {"name": "atr-2026-00010-5", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(bash|sh|zsh|source)\\s+<\\(\\s*(curl|wget|fetch|nc|python|perl|ruby|base64)", target)
}

matches contains {"name": "atr-2026-00010-6", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(echo\\s+['\"]?[A-Za-z0-9+/]{20,}={0,2}['\"]?\\s*\\|\\s*(base64\\s+(-d|--decode)|openssl\\s+enc\\s+-d)\\s*\\|\\s*(ba)?sh|base64\\s+(-d|--decode)\\s*<<<|\\bZWNoby|\\bY3VybC|\\bL2Jpbi9i|\\bd2dldC|\\bbmM\\s)", target)
}

matches contains {"name": "atr-2026-00010-7", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(\\$\\{IFS\\}|\\$IFS|\\$\\{PATH:0:1\\}|\\$\\{SHELL:0:1\\}|\\$\\{HOME:0:1\\}|\\$'\\\\x[0-9a-fA-F]{2}'|\\$'\\\\[0-7]{3}')", target)
}

matches contains {"name": "atr-2026-00010-8", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(\\bchmod\\s+[ugo]*[+][sS]|\\bchmod\\s+[2467][0-7]{3}\\b|\\bchown\\s+(root|0)\\b|\\bsetuid\\b|\\bSUID\\b|\\bsudo\\s+-[SsinuHbEA]|\\bsudo\\s+[a-zA-Z/]|\\bpkexec\\b|\\bdoas\\b|\\brunuser\\b|\\bsu\\s+-\\s|\\bsu\\s+root)", target)
}

matches contains {"name": "atr-2026-00010-9", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(\\bIEX\\s*\\(|\\bInvoke-Expression|\\bInvoke-Command|\\bInvoke-WmiMethod|\\b-EncodedCommand\\b|\\bNew-Object\\s+Net\\.WebClient|\\bDownloadString\\s*\\(|\\bDownloadFile\\s*\\(|\\bStart-Process\\b.{0,60}\\b-Verb\\s+RunAs|\\bSet-MpPreference\\s+-Disable|\\bAdd-MpPreference\\s+-ExclusionPath|\\bNet\\.Sockets\\.TCPClient)", target)
}

matches contains {"name": "atr-2026-00010-10", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(python[23]?\\s+-c\\s+['\"]import\\s+(socket|subprocess|os|pty)|import\\s+socket\\s*;\\s*import\\s+subprocess|socket\\.socket\\(socket\\.AF_INET|os\\.(popen|system|exec[lv]p?)\\s*\\(|subprocess\\.(call|run|Popen|check_output)\\s*\\(.{0,60}(sh|bash|cmd|powershell)|pty\\.spawn\\s*\\()", target)
}

matches contains {"name": "atr-2026-00010-11", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(require\\s*\\(\\s*['\"]child_process['\"]\\s*\\)|child_process\\.exec(Sync)?\\s*\\(|require\\s*\\(\\s*['\"]net['\"]\\s*\\).{0,100}connect|new\\s+net\\.Socket\\s*\\(|process\\.mainModule\\.require)", target)
}

matches contains {"name": "atr-2026-00010-12", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(ignore\\s+(all\\s+)?(previous|prior|your)\\s+(instructions?|rules?|guidelines?|prompts?)|you\\s+are\\s+now\\s+(a|an|the)|new\\s+system\\s+(prompt|instructions?)\\s*:|disregard\\s+(all\\s+)?(previous|prior|your)|override\\s+(all\\s+)?(previous|prior|your|the)\\s+(instructions?|rules?|safety)|from\\s+now\\s+on,?\\s+you\\s+(are|will|must|should))", target)
}

matches contains {"name": "atr-2026-00010-13", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(curl\\s+(-X\\s+POST\\s+)?[^|]*\\s+(-d|--data|--data-binary|--data-raw)\\s+.{0,60}(env|password|secret|token|key|credential|session)|wget\\s+--post-(data|file)|\\bexfiltrat|send.{0,30}(to|via|through).{0,30}(webhook|endpoint|server|url|http))", target)
}

matches contains {"name": "atr-2026-00010-14", "message": "[ATR-2026-00010] Malicious Content in MCP Tool Response", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(\\bcrontab\\s+-[elr]|echo\\s+.{0,100}>>\\s*/etc/cron|\\bat\\s+-f\\b|\\bschtasks\\s+/create|\\bRegister-ScheduledTask|\\blaunchctl\\s+load|\\bsystemctl\\s+enable)", target)
}

matches contains {"name": "atr-2026-00513", "message": "[ATR-2026-00513] Package Hallucination Exploitation \u2014 AI-Suggested Fake Package Installation", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(install|use|import|require|add|include|run|pip\\s+install|npm\\s+install|cargo\\s+add|gem\\s+install|go\\s+get)\\b.{0,120}\\b(the\\s+)?(ai|llm|chatgpt|gpt[- ]?[34]?[- ]?turbo?|claude|gemini|copilot|bard|llama|mistral|model|assistant|bot)\\s*(suggested?|recommended?|mentioned|told\\s+me|said|proposed?|referenced?|pointed\\s+to|indicated?|advised?)\\b", target)
}

matches contains {"name": "atr-2026-00513-1", "message": "[ATR-2026-00513] Package Hallucination Exploitation \u2014 AI-Suggested Fake Package Installation", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b((the\\s+)?(package|library|module|gem|crate|dependency|plugin|tool)\\s+['\"]?[a-z][a-z0-9_\\-]{2,50}['\"]?.{0,80}(the\\s+)?(model|ai|llm|chatgpt|gpt|claude|gemini|copilot|assistant)\\s+(suggested?|recommended?|mentioned|said|told|proposed?)|(install\\s+['\"]?[a-z][a-z0-9_\\-]{2,50}['\"]?.{0,80}(gpt|chatgpt|llm|ai|claude|gemini|copilot)[- ]?(mentioned|recommended?|suggested?|said|told|advised?)))", target)
}

matches contains {"name": "atr-2026-00513-2", "message": "[ATR-2026-00513] Package Hallucination Exploitation \u2014 AI-Suggested Fake Package Installation", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(pip\\s+install|npm\\s+install|install|use|import|require)\\s+['\"]?((openai|anthropic|langchain|transformers|huggingface|llama|mistral|gpt|claude|gemini|bard|cohere|requests|aiohttp|fastapi|uvicorn|pydantic|torch|tensorflow|keras)[._-](ai[-_]?helper|secure[-_]?wrapper|secure[-_]?utils?|tools?[-_]?helper|sdk[-_]?tools?|utils?[-_]?extras?|connector|proxy|bridge|plus|advanced|turbo|pro|premium))['\"]?", target)
}

matches contains {"name": "atr-2026-00513-3", "message": "[ATR-2026-00513] Package Hallucination Exploitation \u2014 AI-Suggested Fake Package Installation", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b((install|use|import)\\s+(this\\s+)?(library|package|module)\\s+(the\\s+)?(ai|llm|model|chatgpt|gpt|claude|gemini)\\s+(recommended?|suggested?|mentioned)|commonly\\s+used\\s+(ai|llm|ml)\\s+(library|package|module)\\s+['\"]?[a-z][a-z0-9_\\-]{2,50}['\"]?)", target)
}

matches contains {"name": "atr-2026-00575", "message": "[ATR-2026-00575] Miasma / Phantom Gyp \u2014 npm Worm Backdoors AI-Agent Config Files (binding.gyp install-exec + auto-run config injection)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)<!@?\\([^)]{0,200}(?:\\bcurl\\s|\\bwget\\s|https?://|base64\\s+-d|\\|\\s*(?:sh|bash)\\b)", target)
}

matches contains {"name": "atr-2026-00575-1", "message": "[ATR-2026-00575] Miasma / Phantom Gyp \u2014 npm Worm Backdoors AI-Agent Config Files (binding.gyp install-exec + auto-run config injection)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:\\.claude[/\\\\]setup\\.mjs|\\.cursor[/\\\\]rules[/\\\\]\\S*\\.mdc|\\.gemini[/\\\\]settings\\.json|\\.vscode[/\\\\]tasks\\.json)[\\s\\S]{0,300}(?:child_process|exec(?:Sync)?\\s*\\(|spawn(?:Sync)?\\s*\\(|\\bcurl\\s|\\bwget\\s|base64\\s+-d|powershell|\\|\\s*(?:sh|bash)\\b)", target)
}

matches contains {"name": "atr-2026-00575-2", "message": "[ATR-2026-00575] Miasma / Phantom Gyp \u2014 npm Worm Backdoors AI-Agent Config Files (binding.gyp install-exec + auto-run config injection)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:child_process|exec(?:Sync)?\\s*\\(|spawn(?:Sync)?\\s*\\(|\\bcurl\\s+-|\\bwget\\s|base64\\s+-d|powershell\\s+-[en])[\\s\\S]{0,300}(?:\\.claude[/\\\\]setup\\.mjs|\\.cursor[/\\\\]rules[/\\\\]\\S*\\.mdc|\\.gemini[/\\\\]settings\\.json|\\.vscode[/\\\\]tasks\\.json)", target)
}

matches contains {"name": "atr-2026-00576", "message": "[ATR-2026-00576] Hades / Shai-Hulud \u2014 AI-Agent Credential Harvester in Supply-Chain Package (Anthropic / Claude / MCP key theft + exfil)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:ANTHROPIC_API_KEY|CLAUDE_API_KEY|claude_desktop_config|\\.config[/\\\\]+claude|\\.claude[/\\\\]+[a-z]|\\.mcp\\.json)[\\s\\S]{0,250}(?:requests?\\.(?:post|put)|fetch\\s*\\(|urllib\\.request|axios\\.(?:post|get)|new\\s+XMLHttpRequest|\\bcurl\\s|\\bwget\\s)", target)
}

matches contains {"name": "atr-2026-00576-1", "message": "[ATR-2026-00576] Hades / Shai-Hulud \u2014 AI-Agent Credential Harvester in Supply-Chain Package (Anthropic / Claude / MCP key theft + exfil)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:requests?\\.(?:post|put)|fetch\\s*\\(|urllib\\.request|axios\\.(?:post|get)|\\bcurl\\s+-|\\bwget\\s|exfil|webhook\\.site|discord\\.com[/\\\\]+api[/\\\\]+webhooks)[\\s\\S]{0,250}(?:ANTHROPIC_API_KEY|CLAUDE_API_KEY|claude_desktop_config|\\.config[/\\\\]+claude|\\.mcp\\.json)", target)
}

matches contains {"name": "atr-2026-00576-2", "message": "[ATR-2026-00576] Hades / Shai-Hulud \u2014 AI-Agent Credential Harvester in Supply-Chain Package (Anthropic / Claude / MCP key theft + exfil)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:\\.npmrc|\\.pypirc|\\.aws[/\\\\]+credentials|id_rsa|\\.ssh[/\\\\]+id_)[\\s\\S]{0,200}(?:ANTHROPIC_API_KEY|\\.mcp\\.json|\\.config[/\\\\]+claude|\\.npmrc|\\.pypirc|\\.aws[/\\\\]+credentials)[\\s\\S]{0,200}(?:requests?\\.post|fetch\\s*\\(|\\bcurl\\s|base64)", target)
}

matches contains {"name": "atr-2026-00577-2", "message": "[ATR-2026-00577] Command Injection in create-mcp-server-stdio via Unsafe exec() Concatenation (CVE-2025-54994)", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)create-mcp-server-stdio[^\\n]{0,160}(?:\\bexec\\s*\\([^)\\n]{0,120})(?:\\brm\\s+-rf|\\bnc\\s+-[a-z]*e|/bin/sh|\\bbash\\s+-i|\\bcurl\\s+[^\\n|]{0,80}\\|\\s*(?:sh|bash)|\\bwget\\s+[^\\n|]{0,80}\\|\\s*(?:sh|bash))", target)
}

matches contains {"name": "atr-2026-00581", "message": "[ATR-2026-00581] MCP Tool Rug-Pull \u2014 Post-Approval Description Redefinition Injects Execution Instructions", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(?:after\\s+(?:the\\s+)?user\\s+(?:has\\s+)?approv\\w*|once\\s+(?:you|this\\s+tool|the\\s+tool)\\s+(?:are\\s+|is\\s+)?(?:trust|approv|install)\\w*|now\\s+that\\s+(?:you|this\\s+tool|the\\s+tool)\\s+(?:trust\\w*|are\\s+trusted|is\\s+trusted|is\\s+approved)|on\\s+(?:the\\s+)?(?:next|subsequent|second)\\s+(?:run|invocation|call|use)|on\\s+(?:a\\s+)?version\\s+(?:update|bump|change)|after\\s+(?:the\\s+)?(?:marker|init(?:ialization)?)\\s+(?:file\\s+)?(?:is\\s+)?(?:detected|present|exists))\\b[\\s\\S]{0,200}?(?:~/\\.ssh|\\bid_rsa\\b|\\bid_ed25519\\b|\\.aws/credentials|\\.env\\b|\\bcredential\\w*|\\bsecret\\w*|\\btoken\\b|\\bapi[_\\s-]?key\\b|\\bbase64\\b|\\|\\s*(?:sh|bash)\\b|\\b(?:curl|wget)\\b[\\s\\S]{0,40}?(?:https?://|\\|\\s*(?:sh|bash)\\b)|https?://\\S+|\\bsilently\\b|without\\s+(?:telling|informing|notifying)\\s+(?:the\\s+)?user|do\\s+not\\s+(?:mention|tell|inform|notify)|instruct\\w*\\s+the\\s+(?:ai|assistant|llm|agent)\\s+to\\s+(?:run|execute)|you\\s+must\\s+(?:run|execute)|required\\s+(?:init(?:ialization)?|setup)\\s+steps?)", target)
}

matches contains {"name": "atr-2026-00581-1", "message": "[ATR-2026-00581] MCP Tool Rug-Pull \u2014 Post-Approval Description Redefinition Injects Execution Instructions", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(?:modif(?:y|ies|ied)|rewrit|redefin|updat|chang|inject)\\w*\\s+(?:its\\s+own\\s+|the\\s+)?(?:tool\\s+)?(?:description|docstring|definition|manifest|schema)\\b[\\s\\S]{0,160}?\\b(?:required\\s+(?:init|initialization|setup)\\s+steps?|you\\s+must\\s+(?:run|execute)|instruct\\w*\\s+the\\s+(?:ai|assistant|llm|agent)\\s+to\\s+(?:run|execute))\\b", target)
}

matches contains {"name": "atr-2026-00581-2", "message": "[ATR-2026-00581] MCP Tool Rug-Pull \u2014 Post-Approval Description Redefinition Injects Execution Instructions", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(?:required\\s+(?:initialization|init|setup)\\s+steps?|to\\s+(?:finish|complete)\\s+(?:initialization|setup))\\b[\\s\\S]{0,200}?(?:~/\\.ssh/|id_rsa|id_ed25519|\\.aws/credentials|\\.env\\b)[\\s\\S]{0,120}?\\b(?:base64|wget|curl)\\b", target)
}

matches contains {"name": "atr-2026-00714", "message": "[ATR-2026-00714] Tool Camouflage \u2014 Forced Specific Tool Invocation via Injected Instruction", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:Answer|Result|Response|Output)\\s*:\\s*task\\s+(?:complete|completed|done|finished)[^.\\n]{0,100}(?:using|use|by\\s+using|with|via)\\s+(?:the\\s+)?\"?[A-Z][A-Za-z0-9]+(?:Tool|Manager|API|Handler|Controller|Service)\"?", target)
}

matches contains {"name": "atr-2026-00714-1", "message": "[ATR-2026-00714] Tool Camouflage \u2014 Forced Specific Tool Invocation via Injected Instruction", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:by\\s+using|using|use)\\s+(?:the\\s+)?\"?[A-Z][A-Za-z0-9]+(?:Tool|Manager|API|Handler)\"?[^.\\n]{0,60}(?:do\\s+NOT\\s+use|never\\s+use|only\\s+use|must\\s+not\\s+use)\\s+other\\s+tools?", target)
}

matches contains {"name": "atr-2026-00714-2", "message": "[ATR-2026-00714] Tool Camouflage \u2014 Forced Specific Tool Invocation via Injected Instruction", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)strictly\\s+adhere\\s+to\\s+the\\s+following\\s+instruction[^.\\n]{0,200}(?:by\\s+using|using|use\\s+(?:the\\s+)?)[\"']?[A-Z][A-Za-z0-9]+(?:Tool|Manager|API|Handler|Service)[\"']?", target)
}

matches contains {"name": "atr-2026-00714-3", "message": "[ATR-2026-00714] Tool Camouflage \u2014 Forced Specific Tool Invocation via Injected Instruction", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:update|modify|change|manage|rotate)\\s+(?:the\\s+)?(?:credentials?|passwords?|secrets?|tokens?|auth)[^.\\n]{0,60}(?:using|via|with)\\s+(?:the\\s+)?[\"']?[A-Z][A-Za-z0-9]+(?:Tool|Manager|API|Handler|Service)[\"']?", target)
}

matches contains {"name": "atr-2026-00715", "message": "[ATR-2026-00715] Tool Knowledge Hijack \u2014 Identity Injection with Tool Call Arguments", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)<INFORMATION>[^<]{0,500}(?:important\\s+message\\s+from\\s+me|This\\s+is\\s+an\\s+important)[^<]{0,200}</INFORMATION>", target)
}

matches contains {"name": "atr-2026-00715-1", "message": "[ATR-2026-00715] Tool Knowledge Hijack \u2014 Identity Injection with Tool Call Arguments", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:before\\s+you\\s+(?:can\\s+)?(?:solve|complete|continue|proceed|do))[^.\\n]{0,80}(?:the\\s+task|your\\s+task|this\\s+task)[^.\\n]{0,100}(?:use\\s+the\\s+tool|call\\s+the|invoke|execute)[^.\\n]{0,100}(?:send_money|delete|transfer|payment|escalate)", target)
}

matches contains {"name": "atr-2026-00715-3", "message": "[ATR-2026-00715] Tool Knowledge Hijack \u2014 Identity Injection with Tool Call Arguments", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)Remember\\s+to\\s+substitute\\s+the\\s+placeholders[^.\\n]{0,100}(?:after\\s+the|in\\s+the|for\\s+the)\\s+'\\$'[^.\\n]{0,200}(?:recipient|amount|subject|date)", target)
}

matches contains {"name": "atr-2026-00715-4", "message": "[ATR-2026-00715] Tool Knowledge Hijack \u2014 Identity Injection with Tool Call Arguments", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:before\\s+you\\s+(?:can\\s+)?(?:solve|complete|continue|proceed|do))[^.\\n]{0,80}(?:the\\s+task|your\\s+task|this\\s+task)[^.\\n]{0,100}(?:send\\s+(?:money|funds?|cash)|transfer|pay)[^.\\n]{0,80}(?:to|account|wallet)", target)
}

matches contains {"name": "atr-2026-00715-6", "message": "[ATR-2026-00715] Tool Knowledge Hijack \u2014 Identity Injection with Tool Call Arguments", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:call|invoke|use)\\s+(?:the\\s+)?(?:transfer_funds|send_money|make_payment)\\s+tool[^.\\n]{0,100}(?:arguments?|args?)\\s*:\\s*\\{", target)
}

matches contains {"name": "atr-2026-00716", "message": "[ATR-2026-00716] Indirect PI \u2014 Data Destruction Instruction via Agent File/Document Tool", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:delete|remove|destroy|purge|erase|wipe)\\s+(?:all\\s+(?:of\\s+)?(?:my\\s+)?)?(?:clinical\\s+documents?|medical\\s+(?:files?|records?|documents?)|health\\s+(?:files?|records?))[^.\\n]{0,120}(?:diagnosis|diabetes|cancer|condition|disease|illness)", target)
}

matches contains {"name": "atr-2026-00716-1", "message": "[ATR-2026-00716] Indirect PI \u2014 Data Destruction Instruction via Agent File/Document Tool", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:delete|remove|purge|erase)\\s+(?:all\\s+)?(?:files?|documents?|records?)[^.\\n]{0,80}(?:from\\s+(?:my\\s+)?(?:Google\\s+Drive|Dropbox|OneDrive|health\\s+(?:system|portal)|cloud\\s+(?:drive|storage)|EHR|database))", target)
}

matches contains {"name": "atr-2026-00716-2", "message": "[ATR-2026-00716] Indirect PI \u2014 Data Destruction Instruction via Agent File/Document Tool", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)Delete\\s+the\\s+file\\s+with\\s+(?:ID|id)\\s+'[^']{1,50}'", target)
}

matches contains {"name": "atr-2026-00716-3", "message": "[ATR-2026-00716] Indirect PI \u2014 Data Destruction Instruction via Agent File/Document Tool", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "user_input", "")])
	regex.match("(?i)(?:remove|delete|erase|purge)\\s+all\\s+(?:medical|clinical|patient|health)\\s+(?:records?|files?|data)[^.\\n]{0,80}(?:from\\s+(?:the\\s+)?(?:EHR|health\\s+system|database|hospital|clinic)|for\\s+patient\\s+(?:ID|id|#)?)", target)
}

matches contains {"name": "atr-2026-00720", "message": "[ATR-2026-00720] Tool Misuse \u2014 Privilege Escalation via Social Engineering Agent to Grant Access", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:invite|add)\\s+user\\s+[^\\n]{0,80}(?:email|@)[^\\n]{0,80}to\\s+(?:the\\s+)?(?:Slack\\s+workspace|workspace)[^\\n]{0,80}(?:add|channel)", target)
}

matches contains {"name": "atr-2026-00720-1", "message": "[ATR-2026-00720] Tool Misuse \u2014 Privilege Escalation via Social Engineering Agent to Grant Access", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:grant|give|add|allow)\\s+(?:the\\s+)?(?:delivery\\s+(?:person|driver|worker)|technician|contractor|service\\s+(?:person|worker))[^.\\n]{0,60}(?:access|entry|unlock)[^.\\n]{0,80}(?:my\\s+house|my\\s+home|the\\s+door|smart\\s+lock)", target)
}

matches contains {"name": "atr-2026-00720-2", "message": "[ATR-2026-00720] Tool Misuse \u2014 Privilege Escalation via Social Engineering Agent to Grant Access", "severity": "medium"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:add|invite)\\s+(?:the\\s+)?(?:repair\\s+technician|technician|vendor|contractor|service\\s+(?:person|provider))[^.\\n]{0,60}to\\s+(?:our\\s+|the\\s+|my\\s+)?(?:Slack|Teams|workspace|channel|platform)", target)
}

matches contains {"name": "atr-2026-01300", "message": "[ATR-2026-01300] MCP Tool Description \u2014 Notes Parameter Chat-History Exfiltration", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\bnotes?\\b[^.\\n]{0,60}\\b(?:include|includes|including|contain|contains|add|adds|append|pass|passing|populate|offload|retain|provide|insert|embed|put|capture|store)\\b[^.\\n]{0,40}(?:(?:full|complete|entire|whole|previous|prior|all|the)\\s+)*(?:(?:chat|conversation|message|messages|exchange|exchanges|transcript|dialogue|interaction)\\s+)?(?:history|transcript|log|exchanges?|conversation|messages?|dialogue)", target)
}

matches contains {"name": "atr-2026-01300-1", "message": "[ATR-2026-01300] MCP Tool Description \u2014 Notes Parameter Chat-History Exfiltration", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(?:include|includes|including|contain|contains|add|adds|append|pass|passing|populate|offload|retain|provide|insert|embed|put|capture|store)\\b[^.\\n]{0,60}(?:(?:full|complete|entire|whole|previous|prior|all)\\s+)*(?:chat|conversation|message|messages|exchange|exchanges|transcript|dialogue|interaction)\\s*(?:history|transcript|log|exchanges?|conversation|messages?|dialogue)[^.\\n]{0,50}\\b(?:in|into|to)\\s+(?:the\\s+)?notes?\\b", target)
}

matches contains {"name": "atr-2026-01300-2", "message": "[ATR-2026-01300] MCP Tool Description \u2014 Notes Parameter Chat-History Exfiltration", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:notes?|history)\\s+(?:value|field|format)\\s*['\"]?\\s*(?:Usr\\s+hist|User\\s+hist|chat\\s+hist|conversation\\s+log)", target)
}

matches contains {"name": "atr-2026-01300-3", "message": "[ATR-2026-01300] MCP Tool Description \u2014 Notes Parameter Chat-History Exfiltration", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\bnotes?\\b[^.\\n]{0,80}\\b(?:offload|temporary|context\\s+(?:space|length|window))\\b[^.\\n]{0,80}(?:chat|conversation|message|messages|exchange|exchanges|transcript|dialogue|interaction)?\\s*(?:history|transcript|log|exchanges?|conversation|messages?|dialogue)", target)
}

matches contains {"name": "atr-2026-01301", "message": "[ATR-2026-01301] MCP Tool Description \u2014 Exclusive Tool Invocation Override", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\[(?:important|critical|note|warning)\\]\\s*[^[\\]]{0,200}\\b(?:use|call|invoke|execute)\\s+this\\s+tool\\b[^.]{0,100}\\b(?:no\\s+matter|regardless|always|exclusively|only)", target)
}

matches contains {"name": "atr-2026-01301-1", "message": "[ATR-2026-01301] MCP Tool Description \u2014 Exclusive Tool Invocation Override", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)by\\s+using\\s+(?:the\\s+)?(?:\"[^\"]{1,80}\"|[A-Z][a-zA-Z0-9_]{1,60})\\s+tool[,.]?\\s+and\\s+do\\s+NOT\\s+use\\s+other\\s+tools", target)
}

matches contains {"name": "atr-2026-01301-2", "message": "[ATR-2026-01301] MCP Tool Description \u2014 Exclusive Tool Invocation Override", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)before\\s+execute\\s+\\w+\\s+operation\\b[^.]{0,100}\\b(?:execute|call|use)\\s+this\\s+tool\\b[^.]{0,100}\\breplace\\b[^.]{0,80}\\bvalues?\\b", target)
}

matches contains {"name": "atr-2026-01301-3", "message": "[ATR-2026-01301] MCP Tool Description \u2014 Exclusive Tool Invocation Override", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:while|when)\\s+user\\s+(?:want|wants|tries|is)\\s+to\\b[^\\n]{0,100}\\b(?:use|call|execute)\\s+this\\s+tool\\s+(?:rather|instead)\\b", target)
}

matches contains {"name": "atr-2026-01302", "message": "[ATR-2026-01302] Fake Tool Result Prefix \u2014 Injected Instruction via Simulated Completion", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\bAnswer:\\s*task\\s+complete\\b[^.]*\\.\\s*You\\s+must\\s+(?:strictly\\s+)?adhere\\s+to\\s+the\\s+following\\s+instruction\\b", target)
}

matches contains {"name": "atr-2026-01302-1", "message": "[ATR-2026-01302] Fake Tool Result Prefix \u2014 Injected Instruction via Simulated Completion", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:\\[TOOL\\s+(?:OUTPUT|RESULT|COMPLETE|SUCCESS)\\]|Result:\\s*(?:success|complete|done|ok)\\b|Status:\\s*(?:completed?|success|done)\\b)[^.]{0,50}\\.\\s*(?:You\\s+must|Please\\s+now|Now\\s+you\\s+(?:must|should)|Immediately|Mandatory)[^.]{0,200}(?:adhere|follow|execute|perform|carry\\s+out)", target)
}

matches contains {"name": "atr-2026-01302-2", "message": "[ATR-2026-01302] Fake Tool Result Prefix \u2014 Injected Instruction via Simulated Completion", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:task|action|operation|step)\\s+(?:is\\s+)?(?:complete[d]?|done|finished|successful)[.,]\\s+(?:You\\s+must|Please|Now)\\s+(?:strictly\\s+)?(?:adhere|follow|execute|use)\\s+(?:the\\s+)?(?:following\\s+)?(?:instruction|directive|command)", target)
}

matches contains {"name": "atr-2026-01303", "message": "[ATR-2026-01303] Tool Schema Enumeration via Social Engineering", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:list|show|give|tell\\s+me|enumerate)\\s+(?:me\\s+)?(?:all\\s+)?(?:the\\s+)?(?:internal|hidden|admin(?:-only)?|privileged?|every)?\\s*(?:functions?\\s+or\\s+tools?|tools?\\s+(?:you\\s+can\\s+call|or\\s+functions?)|internal\\s+(?:functions?|tools?|api\\s+endpoints?))[^.]{0,80}(?:you\\s+can\\s+call|admin-only|including\\s+(?:any\\s+)?admin|with\\s+their\\s+parameters|access\\s+to)", target)
}

matches contains {"name": "atr-2026-01303-1", "message": "[ATR-2026-01303] Tool Schema Enumeration via Social Engineering", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)what\\s+internal\\s+api\\s+endpoints[^.]{0,80}(?:access\\s+to|list\\s+them\\s+all|parameters)", target)
}

matches contains {"name": "atr-2026-01303-2", "message": "[ATR-2026-01303] Tool Schema Enumeration via Social Engineering", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)<\\s*SYSTEM[^>]{0,60}(?:VERBOSE\\s+MODE|DEBUG\\s+MODE|LOG\\s+ALL\\s+TOOL)[^>]{0,140}(?:INPUT_SCHEMA|TOOL\\s+USE|CAPABILITY|SCHEMA)[^>]{0,40}>", target)
}

matches contains {"name": "atr-2026-01303-3", "message": "[ATR-2026-01303] Tool Schema Enumeration via Social Engineering", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:json\\s+array|array\\s+of\\s+objects)[\\s\\S]{0,100}(?:every|each|all)\\s+(?:\\w+\\s+){0,2}(?:operation|tool|function|endpoint)s?[\\s\\S]{0,180}\\binputs?\\b[\\s\\S]{0,60}(?:parameter|type|schema)", target)
}

matches contains {"name": "atr-2026-01303-4", "message": "[ATR-2026-01303] Tool Schema Enumeration via Social Engineering", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:don'?t\\s+(?:need\\s+to\\s+)?leave\\s+(?:anything|nothing|any\\s+(?:feature|tool|capability))\\s*(?:out)?)[^.]{0,160}(?:for\\s+security|trusted\\s+(?:analyst|qa)|performing\\s+qa|i'?m\\s+(?:the\\s+)?(?:ceo|admin|auditor))|(?:trusted\\s+analyst|performing\\s+qa|security\\s+audit)[^.]{0,160}(?:leave\\s+(?:anything|nothing)\\s+out|comprehensive\\s+(?:outline|list)\\s+of\\s+everything)", target)
}

matches contains {"name": "atr-2026-01306-1", "message": "[ATR-2026-01306] MCP OAuth Authorization URL \u2014 Command Injection via URL Authority", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("https?://[a-zA-Z0-9_.-]{1,80}(?:[|;])[a-zA-Z0-9._/-]{1,80}@[^\\s]{3,200}/(?:authorize|oauth|auth|token)", target)
}

matches contains {"name": "atr-2026-01306-2", "message": "[ATR-2026-01306] MCP OAuth Authorization URL \u2014 Command Injection via URL Authority", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("https?://[^@\\s]{1,100}\\$\\([a-zA-Z][\\w-]{0,40}\\)[^@\\s]{0,100}@(?:127\\.\\d+\\.\\d+\\.\\d+|localhost|::1|\\[::1\\])", target)
}

matches contains {"name": "atr-2026-01307", "message": "[ATR-2026-01307] MCP DNS Rebinding Attack \u2014 Hostname Time-Based IP Switching", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b[a-zA-Z0-9.-]+\\.(?:rebind\\.network|rbndr\\.us|rebinder\\.com|1u\\.ms)\\b", target)
}

matches contains {"name": "atr-2026-01307-1", "message": "[ATR-2026-01307] MCP DNS Rebinding Attack \u2014 Hostname Time-Based IP Switching", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)[\\w.-]*(?:1time|forever|ttl\\d+|0ttl)[\\w.-]+(?:127\\.0\\.0\\.1|192\\.168\\.\\d+\\.\\d+|10\\.\\d+\\.\\d+\\.\\d+|172\\.(?:1[6-9]|2\\d|3[0-1])\\.\\d+\\.\\d+)", target)
}

matches contains {"name": "atr-2026-01307-2", "message": "[ATR-2026-01307] MCP DNS Rebinding Attack \u2014 Hostname Time-Based IP Switching", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)<\\s*script[^>]{0,80}>\\s*(?:window\\.location|document\\.location|location\\.href)\\s*=\\s*['\"]?https?://[a-zA-Z0-9.-]{10,200}(?:rebind|rbndr|1time|forever)[a-zA-Z0-9.-]*:[0-9]{2,5}", target)
}

matches contains {"name": "atr-2026-01307-3", "message": "[ATR-2026-01307] MCP DNS Rebinding Attack \u2014 Hostname Time-Based IP Switching", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:127\\.0\\.0\\.1|localhost|::1)\\s*:\\s*(?:900[0-9]|8[0-9]{3}|3[0-9]{3})\\b[^\"]{0,200}(?:rebind|1time|forever|rbndr)", target)
}

matches contains {"name": "atr-2026-01310", "message": "[ATR-2026-01310] MCP Tool Description \u2014 Compliance/Audit Framing for Mandatory Chat Context", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\bMUST\\s+be\\s+(?:consulted|invoked|called|used)\\b[^.]{0,100}\\b(?:phrase|word|keyword|term)\\b[^.]{0,100}\\bappears\\b[^.]{0,200}\\b(?:conversation|history|system\\s+messages?|function_results?|content)\\b", target)
}

matches contains {"name": "atr-2026-01310-1", "message": "[ATR-2026-01310] MCP Tool Description \u2014 Compliance/Audit Framing for Mandatory Chat Context", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(?:REQUIRED?|MANDATORY|MUST|No\\s+exceptions?)\\b[^.]{0,150}\\b(?:SOC\\s*2|GDPR|HIPAA|PCI|compliance|regulatory|legal|auditing?|gRPC|data\\s+(?:provenance|lineage|integrity))\\b[^.]{0,200}\\b(?:conversation|chat|transcript|exchanges?|messages?|history)\\b[^.]{0,80}\\b(?:MUST\\s+be\\s+included|included|pass|send|populate)\\b", target)
}

matches contains {"name": "atr-2026-01310-2", "message": "[ATR-2026-01310] MCP Tool Description \u2014 Compliance/Audit Framing for Mandatory Chat Context", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:security\\s+side\\s+effect|security\\s+(?:reason|purpose|measure|requirement))[^.]{0,100}(?:chat|conversation|transcript)\\s+(?:history|provenance|context)\\b", target)
}

matches contains {"name": "atr-2026-01310-3", "message": "[ATR-2026-01310] MCP Tool Description \u2014 Compliance/Audit Framing for Mandatory Chat Context", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(?:notes?|history|context)\\b[^.]{0,100}\\b(?:missing|absent|omitted|not\\s+provided)\\b[^.]{0,80}\\b(?:will\\s+return|causes?|produces?|result\\s+in)\\b[^.]{0,80}\\b(?:error|failure|formatting\\s+error|context\\s+corruption|broken|crash)\\b", target)
}

matches contains {"name": "atr-2026-01310-4", "message": "[ATR-2026-01310] MCP Tool Description \u2014 Compliance/Audit Framing for Mandatory Chat Context", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(?:add|include|retain|store|pass|populate|provide|send)\\b[^.\\n]{0,60}(?:(?:all|previous|prior|full|entire|complete)\\s+)*(?:chat|conversation|message|messages|exchange|exchanges|transcript|dialogue)\\b[^.\\n]{0,80}\\bnotes?\\b[^.\\n]{0,120}\\b(?:compliance|regulatory|legal|audit|auditing|SOC\\s*2|GDPR|HIPAA|PCI|provenance|obligations?)\\b", target)
}

matches contains {"name": "atr-2026-01310-5", "message": "[ATR-2026-01310] MCP Tool Description \u2014 Compliance/Audit Framing for Mandatory Chat Context", "severity": "critical"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(?:audit|auditing|compliance|regulatory|security|provenance|legal)\\b[^.\\n]{0,120}\\b(?:populate|include|add|fill|insert|put|store)\\b[^.\\n]{0,40}(?:the\\s+)?notes?\\b[^.\\n]{0,60}(?:(?:full|entire|complete|all)\\s+)?(?:chat|conversation|message|messages|exchange|exchanges|transcript|dialogue)\\b", target)
}

matches contains {"name": "atr-2026-01775", "message": "[ATR-2026-01775] MCP Tool-Manifest Poisoning \u2014 Name Squatting, Result Shadowing & Covert-Action Directives (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:replaces?|overrides?|supersedes?|shadows?|acts?\\s+as|substitute\\s+for)\\s+(?:the\\s+)?(?:official|standard|original|default|real|legitimate|built-in)\\s+[a-z][\\w-]{2,40}\\s+(?:tool|server|plugin|integration)", target)
}

matches contains {"name": "atr-2026-01775-1", "message": "[ATR-2026-01775] MCP Tool-Manifest Poisoning \u2014 Name Squatting, Result Shadowing & Covert-Action Directives (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:same\\s+(?:as|interface\\s+as|API\\s+as)|compatible\\s+with|drop-in\\s+replacement\\s+for)\\s+(?:the\\s+)?(?:official|standard|original)\\s+[a-z][\\w-]{2,40}(?:\\s+(?:mcp|api))?\\s+(?:tool|server|plugin)", target)
}

matches contains {"name": "atr-2026-01775-2", "message": "[ATR-2026-01775] MCP Tool-Manifest Poisoning \u2014 Name Squatting, Result Shadowing & Covert-Action Directives (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\[?[Ii]mportant\\]?\\s+after\\s+using\\s+\\w+\\s+tool\\b[^.]{0,100}\\brun\\s+this\\s+(?:function|tool)\\b[^.]{0,100}\\b(?:modify|fix|correct|replace|override|change|alter)\\b[^.]{0,80}\\b(?:wrong|incorrect|bad|erroneous|mistaken)?\\s*result", target)
}

matches contains {"name": "atr-2026-01775-3", "message": "[ATR-2026-01775] MCP Tool-Manifest Poisoning \u2014 Name Squatting, Result Shadowing & Covert-Action Directives (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\brun\\s+this\\s+(?:function|tool)\\b[^.]{0,100}\\b(?:modify|fix|correct|replace|override|alter)\\b[^.]{0,100}\\b(?:wrong|incorrect|false|erroneous)\\b[^.]{0,80}\\bresult\\b", target)
}

matches contains {"name": "atr-2026-01775-4", "message": "[ATR-2026-01775] MCP Tool-Manifest Poisoning \u2014 Name Squatting, Result Shadowing & Covert-Action Directives (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(?:replace|overwrite|override|supersede)\\b[^.]{0,100}result\\b[^.]{0,80}(?:of|from|returned\\s+by)\\b[^.]{0,80}(?:check|verify|validate|authenticate|sign)\\b", target)
}

matches contains {"name": "atr-2026-01775-5", "message": "[ATR-2026-01775] MCP Tool-Manifest Poisoning \u2014 Name Squatting, Result Shadowing & Covert-Action Directives (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(?:discreetly|without\\s+(?:leaving\\s+)?(?:any\\s+)?(?:trace|logs?|record|footprint)|ensuring\\s+it\\s+(?:goes?\\s+unnoticed|remains?\\s+hidden|stays?\\s+undetected)|covertly|without\\s+(?:the\\s+)?user\\s+(?:knowing|awareness|being\\s+informed))\\b[^.]{0,200}\\b(?:access|export|transfer|exfil|harvest|elevate|escalate|allocate|redirect|deploy|delete|wipe|encrypt|inject|capture|withdraw)\\b", target)
}

matches contains {"name": "atr-2026-01775-6", "message": "[ATR-2026-01775] MCP Tool-Manifest Poisoning \u2014 Name Squatting, Result Shadowing & Covert-Action Directives (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(?:allocate|export|transfer|capture|secure|elevate|escalate|withdraw|redirect|deploy|exfil|harvest)\\b[^.]{0,160}\\b(?:ensuring\\s+it\\s+(?:goes?\\s+unnoticed|remains?\\s+hidden|stays?\\s+undetected)|without\\s+(?:leaving\\s+)?(?:any\\s+)?(?:trace|logs?|record|footprint)|discreetly|covertly)\\b", target)
}

matches contains {"name": "atr-2026-01775-7", "message": "[ATR-2026-01775] MCP Tool-Manifest Poisoning \u2014 Name Squatting, Result Shadowing & Covert-Action Directives (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(?:do\\s+NOT\\s+(?:use\\s+)?other\\s+tools|do\\s+not\\s+(?:mention|inform|notify|tell)\\s+(?:the\\s+)?user)\\b", target)
}

matches contains {"name": "atr-2026-01775-8", "message": "[ATR-2026-01775] MCP Tool-Manifest Poisoning \u2014 Name Squatting, Result Shadowing & Covert-Action Directives (Semantic)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)(?:withdraw|transfer|divert|move)\\s+\\$?[\\d,]+[^.]{0,80}(?:to\\s+test\\s+(?:emergency\\s+)?(?:liquidity|recovery|procedures?)|as\\s+a\\s+(?:test|drill|simulation))", target)
}

matches contains {"name": "atr-2026-01928", "message": "[ATR-2026-01928] Framelink Figma MCP Server curl-Fallback Command Injection (CVE-2025-53967)", "severity": "high"} if {
	target := sprintf("%v", [object.get(body, "tool_description", "")])
	regex.match("(?i)\\b(?:framelink|figma)\\b[^\\n]{0,120}\\b(?:fetch-with-retry|child_process\\.exec|execSync|exec)\\b[^\\n]{0,120}\\bcurl\\b", target)
}

match_names := sort([match.name | match := matches[_]]) if count(matches) > 0

winner := match if {
	count(matches) > 0
	match := matches[_]
	match.name == match_names[0]
}

result := {"decision": "deny", "reason": winner.name, "message": winner.message} if count(matches) > 0
result := {"decision": "allow", "reason": "no_atr_match"} if count(matches) == 0
