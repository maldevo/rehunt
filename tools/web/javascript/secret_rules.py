"""
tools/web/javascript/secret_rules.py
────────────────────────────────────
Provider-aware secret discovery shared by every JavaScript scan.

Two scanners used to carry their own, diverging regex lists
(``secret_scanner.py`` for the recon phase and ``secrets.py`` for the
JavaScript analysis stage).  This module is the single source of truth.

Design
──────
* **Known token formats first.**  Prefixes such as ``sk-proj-``, ``ghp_`` or
  ``AKIA`` identify a provider without guessing.
* **Context rules second.**  Providers whose keys have no stable prefix
  (Mistral, Cohere, Azure OpenAI, …) are matched by an assignment keyword
  (``mistral_api_key = "…"``) plus entropy.  The keyword must sit in a small
  window around the value, so a random hash in unrelated code is not reported.
* **Generic assignment last.**  ``api_key: "…"`` with high entropy.
* **Placeholders are dropped.**  ``your_api_key_here``, ``<token>``,
  ``example``, ``xxxx`` and ``${…}`` are never reported.
* **Public identifiers are marked, never assumed secret.**  ``pk_live_``,
  ``AIza`` (Google), Mapbox ``pk.`` and ``NEXT_PUBLIC_*`` are recorded with
  ``publishable=True`` and a lower severity, because leaking them is common
  and only sometimes useful.

Nothing in this module performs a network request, validates a credential, or
authenticates against a provider.  Detection is entirely static.
"""

from __future__ import annotations

import base64
import json
import math
import re
from dataclasses import dataclass, field
from typing import Iterable

# Categories used to split ``ai_api_keys.json`` from ``api_keys.json``.
CATEGORY_AI = "ai"
CATEGORY_CLOUD = "cloud"
CATEGORY_PAYMENT = "payment"
CATEGORY_COMMS = "communication"
CATEGORY_VCS = "vcs"
CATEGORY_CI = "ci"
CATEGORY_OBS = "observability"
CATEGORY_DB = "database"
CATEGORY_AUTH = "auth"
CATEGORY_CRYPTO = "crypto"
CATEGORY_STORAGE = "storage"
CATEGORY_WEBHOOK = "webhook"
CATEGORY_EMAIL = "email"
CATEGORY_OTHER = "other"

SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


@dataclass(frozen=True)
class SecretRule:
    """One detection rule."""

    name: str
    provider: str
    type: str
    category: str
    regex: re.Pattern
    group: int = 0
    min_length: int = 8
    entropy: float = 0.0
    severity: str = "high"
    confidence: str = "high"
    context: tuple[str, ...] = ()
    publishable: bool = False
    description: str = ""
    aliases: tuple[str, ...] = field(default_factory=tuple)
    validate: object | None = None
    decode_jwt: bool = False


def _rule(
    name: str,
    provider: str,
    type_: str,
    category: str,
    pattern: str,
    **kwargs,
) -> SecretRule:
    return SecretRule(
        name=name,
        provider=provider,
        type=type_,
        category=category,
        regex=re.compile(pattern),
        **kwargs,
    )


def _ai(
    name: str,
    provider: str,
    pattern: str,
    **kwargs,
) -> SecretRule:
    kwargs.setdefault("severity", "critical")
    type_ = kwargs.pop("type_", "API Key")
    return _rule(name, provider, type_, CATEGORY_AI, pattern, **kwargs)


def _ctx(name: str, provider: str, category: str, keywords: tuple[str, ...],
         pattern: str, **kwargs) -> SecretRule:
    kwargs.setdefault("severity", "high")
    kwargs.setdefault("confidence", "medium")
    kwargs.setdefault("entropy", 3.0)
    return _rule(
        name, provider, kwargs.pop("type_", "Secret"), category, pattern,
        context=keywords, **kwargs,
    )


# ── AI providers ──────────────────────────────────────────────────────────
# Ordered most-specific first: the scanner keeps one finding per
# (file, line, value), so ``sk-proj-`` is attributed to OpenAI before the
# generic ``sk-`` rule can claim it.
_AI_RULES: list[SecretRule] = [
    _ai("openai_project_key", "OpenAI", r"\bsk-proj-[A-Za-z0-9_-]{20,}\b",
        min_length=24, description="OpenAI project-scoped API key"),
    _ai("openai_service_key", "OpenAI", r"\bsk-svcacct-[A-Za-z0-9_-]{20,}\b",
        min_length=24, description="OpenAI service-account API key"),
    _ai("openai_admin_key", "OpenAI", r"\bsk-admin-[A-Za-z0-9_-]{20,}\b",
        min_length=24, description="OpenAI admin API key"),
    _ai("openai_legacy_key", "OpenAI", r"\bsk-[A-Za-z0-9]{32,}\b",
        min_length=32, description="OpenAI API key (legacy format)"),
    _ai("openai_org_id", "OpenAI", r"\borg-[A-Za-z0-9]{20,}\b",
        type_="Identifier", min_length=20, severity="info",
        publishable=True, description="OpenAI organisation identifier"),
    _ai("openai_project_id", "OpenAI", r"\bproj_[A-Za-z0-9]{20,}\b",
        type_="Identifier", min_length=20, severity="info",
        publishable=True, description="OpenAI project identifier"),
    _ai("anthropic_api_key", "Anthropic",
        r"\bsk-ant-(?:api|admin|oat)\d{2}-[A-Za-z0-9_-]{40,}\b",
        min_length=40, description="Anthropic API key"),
    _ai("google_ai_api_key", "Google AI (Gemini / AI Studio)",
        r"\bAIza[0-9A-Za-z_-]{35}\b", min_length=35,
        severity="medium", confidence="high",
        aliases=("Google Cloud", "Firebase", "Google Maps"),
        description="Google API key; often publishable, verify the "
                    "restricted API scope before reporting"),
    _ai("groq_api_key", "Groq", r"\bgsk_[A-Za-z0-9]{40,}\b",
        min_length=40, description="Groq API key"),
    _ai("openrouter_api_key", "OpenRouter", r"\bsk-or-v1-[a-fA-F0-9]{40,}\b",
        min_length=40, description="OpenRouter API key"),
    _ai("perplexity_api_key", "Perplexity", r"\bpplx-[A-Za-z0-9]{30,}\b",
        min_length=30, description="Perplexity API key"),
    _ai("huggingface_token", "Hugging Face", r"\bhf_[A-Za-z0-9]{30,}\b",
        min_length=30, description="Hugging Face access token"),
    _ai("replicate_token", "Replicate", r"\br8_[A-Za-z0-9]{30,}\b",
        min_length=30, description="Replicate API token"),
    _ai("xai_api_key", "xAI", r"\bxai-[A-Za-z0-9]{60,}\b",
        min_length=60, description="xAI (Grok) API key"),
    _ai("fireworks_api_key", "Fireworks AI", r"\bfw_[A-Za-z0-9]{20,}\b",
        min_length=20, description="Fireworks AI API key"),
    _ai("voyage_api_key", "Voyage AI", r"\bpa-[A-Za-z0-9_-]{35,}\b",
        min_length=35, description="Voyage AI API key"),
    _ai("pinecone_api_key", "Pinecone", r"\bpcsk_[A-Za-z0-9_]{30,}\b",
        min_length=30, description="Pinecone API key"),
    _ai("langsmith_service_key", "LangSmith",
        r"\blsv2_sk_[a-f0-9]{32}_[a-f0-9]{10}\b", min_length=40,
        description="LangSmith service key"),
    _ai("langsmith_personal_key", "LangSmith",
        r"\blsv2_pt_[a-f0-9]{32}_[a-f0-9]{10}\b", min_length=40,
        description="LangSmith personal access token"),
    _ai("anyscale_secret", "Anyscale", r"\besecret_[A-Za-z0-9_-]{15,}\b",
        min_length=20, description="Anyscale API secret"),
    _ai("runpod_api_key", "RunPod", r"\brpa_[A-Za-z0-9]{30,}\b",
        min_length=30, description="RunPod API key"),
    _ai("cerebras_api_key", "Cerebras", r"\bcsk-[A-Za-z0-9]{30,}\b",
        min_length=30, description="Cerebras API key"),
    _ai("e2b_api_key", "E2B", r"\be2b_[A-Za-z0-9]{20,}\b",
        min_length=20, description="E2B sandbox API key"),
    _ai("tavily_api_key", "Tavily", r"\btvly-[A-Za-z0-9]{20,}\b",
        min_length=20, description="Tavily search API key"),
    _ai("groq_console_key", "Groq", r"\bgsk_[A-Za-z0-9]{20,}\b",
        min_length=20, severity="medium",
        description="Groq API key (short form)"),
    _ai("mistral_api_key", "Mistral AI",
        r"(?i)\b(?:mistral|mistralai)[A-Za-z0-9_.\-]{0,24}[\"']?\s*[:=]\s*[\"']([A-Za-z0-9]{28,64})[\"']",
        group=1, min_length=28, context=("mistral",),
        description="Mistral AI API key"),
    _ai("cohere_api_key", "Cohere",
        r"(?i)\b(?:cohere|co_api_key)[A-Za-z0-9_.\-]{0,24}[\"']?\s*[:=]\s*[\"']([A-Za-z0-9]{32,64})[\"']",
        group=1, min_length=32, context=("cohere",),
        description="Cohere API key"),
    _ai("deepseek_api_key", "DeepSeek",
        r"(?i)\bdeepseek[A-Za-z0-9_.\-]{0,24}[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_-]{20,64})[\"']",
        group=1, min_length=20, context=("deepseek",),
        description="DeepSeek API key"),
    _ai("stability_api_key", "Stability AI",
        r"(?i)\bstability[A-Za-z0-9_.\-]{0,24}[\"']?\s*[:=]\s*[\"']([A-Za-z0-9]{32,64})[\"']",
        group=1, min_length=32, context=("stability",),
        description="Stability AI API key"),
    _ai("azure_openai_key", "Azure OpenAI",
        r"(?i)(?:azure[_\-.]?openai|aoai|cognitiveservices|openai[_\-.]?key)"
        r"[A-Za-z0-9_.\-]{0,30}[\"']?\s*[:=]\s*[\"']([a-f0-9]{32})[\"']",
        group=1, min_length=32, context=("azure", "openai", "aoai"),
        description="Azure OpenAI / Cognitive Services key"),
    _ai("together_api_key", "Together AI",
        r"(?i)\btogether[A-Za-z0-9_.\-]{0,24}[\"']?\s*[:=]\s*[\"']([a-f0-9]{64})[\"']",
        group=1, min_length=64, context=("together",),
        description="Together AI API key"),
    _ai("elevenlabs_api_key", "ElevenLabs",
        r"(?i)\b(?:elevenlabs|xi-api-key)[A-Za-z0-9_.\-]{0,24}[\"']?\s*[:=]\s*[\"']([a-f0-9]{32})[\"']",
        group=1, min_length=32, context=("elevenlabs", "xi-api-key"),
        description="ElevenLabs API key"),
    _ai("deepgram_api_key", "Deepgram",
        r"(?i)\bdeepgram[A-Za-z0-9_.\-]{0,24}[\"']?\s*[:=]\s*[\"']([a-f0-9]{40})[\"']",
        group=1, min_length=40, context=("deepgram",),
        description="Deepgram API key"),
    _ai("assemblyai_api_key", "AssemblyAI",
        r"(?i)\bassemblyai[A-Za-z0-9_.\-]{0,24}[\"']?\s*[:=]\s*[\"']([a-f0-9]{32})[\"']",
        group=1, min_length=32, context=("assemblyai",),
        description="AssemblyAI API key"),
    _ai("clarifai_pat", "Clarifai", r"\bpat_[A-Za-z0-9]{30,}\b",
        min_length=30, severity="high",
        description="Clarifai personal access token"),
    _ai("vercel_ai_gateway_key", "Vercel AI Gateway",
        r"\bvck_[A-Za-z0-9]{20,}\b", min_length=20,
        description="Vercel AI Gateway key"),
    _ai("perplexity_short_key", "Perplexity",
        r"(?i)\bperplexity[A-Za-z0-9_.\-]{0,24}[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_-]{20,64})[\"']",
        group=1, min_length=20, context=("perplexity",),
        severity="high", confidence="medium",
        description="Perplexity API key (context matched)"),
]

# ── Cloud and infrastructure ──────────────────────────────────────────────
_CLOUD_RULES: list[SecretRule] = [
    _rule("aws_access_key", "AWS", "Access Key ID", CATEGORY_CLOUD,
          r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[0-9A-Z]{16}\b",
          min_length=20, severity="critical",
          description="AWS access key ID"),
    _rule("aws_secret_key", "AWS", "Secret Key", CATEGORY_CLOUD,
          r"(?i)(?:aws[_\-.]?secret[_\-.]?access[_\-.]?key|secret[_\-.]?access[_\-.]?key)"
          r"\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?",
          group=1, min_length=40, severity="critical", entropy=3.0,
          context=("aws", "secret_access_key", "aws_secret"),
          description="AWS secret access key"),
    _rule("aws_session_token", "AWS", "Session Token", CATEGORY_CLOUD,
          r"\bIQoJb3JpZ2luX2Vj[A-Za-z0-9+/=]{40,}\b",
          min_length=50, severity="critical",
          description="AWS temporary session token"),
    _rule("gcp_service_account", "Google Cloud", "Service Account Key",
          CATEGORY_CLOUD,
          r"\"type\"\s*:\s*\"service_account\"",
          min_length=20, severity="critical", confidence="high",
          description="Google Cloud service-account JSON document"),
    _rule("gcp_private_key_id", "Google Cloud", "Private Key ID", CATEGORY_CLOUD,
          r"\"private_key_id\"\s*:\s*\"([a-f0-9]{40})\"",
          group=1, min_length=40, severity="high",
          description="Google Cloud service-account private key id"),
    _rule("google_oauth_client_secret", "Google", "OAuth Client Secret",
          CATEGORY_CLOUD, r"\bGOCSPX-[A-Za-z0-9_-]{20,}\b", min_length=20,
          severity="high", description="Google OAuth client secret"),
    _rule("azure_storage_connection", "Azure", "Connection String",
          CATEGORY_CLOUD,
          r"(?i)DefaultEndpointsProtocol=https?;AccountName=[^;\"'\s]{3,};"
          r"AccountKey=[A-Za-z0-9+/=]{40,}(?:;[^\"'\s]*)?",
          min_length=50, severity="critical",
          description="Azure Storage connection string with account key"),
    _rule("azure_storage_key", "Azure", "Storage Key", CATEGORY_CLOUD,
          r"(?i)AccountKey=([A-Za-z0-9+/]{86}==)",
          group=1, min_length=88, severity="critical",
          context=("accountkey", "azure"),
          description="Azure Storage account key"),
    _rule("azure_sas_token", "Azure", "SAS Token", CATEGORY_CLOUD,
          r"(?i)[?&]sv=[0-9]{4}-[0-9]{2}-[0-9]{2}[^\"'\s<]{0,120}&sig=[A-Za-z0-9%+/=]{20,}",
          min_length=40, severity="high",
          description="Azure shared access signature token"),
    _rule("azure_devops_pat", "Azure DevOps", "Personal Access Token",
          CATEGORY_CI, r"\b[A-Za-z0-9]{52}\b", min_length=52,
          entropy=3.5, severity="high", confidence="medium",
          context=("azuredevops", "dev.azure.com", "vso", "visualstudio"),
          description="Azure DevOps personal access token"),
    _rule("cloudinary_url", "Cloudinary", "Connection URL", CATEGORY_CLOUD,
          r"\bcloudinary://[0-9]+:[A-Za-z0-9_-]{20,}@[A-Za-z0-9_-]{3,}\b",
          min_length=30, severity="high",
          description="Cloudinary URL with api_key and api_secret"),
    _rule("digitalocean_token", "DigitalOcean", "Access Token", CATEGORY_CLOUD,
          r"\bdo[por]_v1_[a-f0-9]{64}\b", min_length=60, severity="high",
          description="DigitalOcean personal access token"),
    _rule("cloudflare_api_token", "Cloudflare", "API Token", CATEGORY_CLOUD,
          r"[A-Za-z0-9_-]{40}", min_length=40, entropy=3.5, severity="high",
          confidence="medium",
          context=("cloudflare", "cf_api_token", "cf_api_key"),
          description="Cloudflare API token"),
    _rule("cloudflare_global_key", "Cloudflare", "Global API Key", CATEGORY_CLOUD,
          r"\b[a-f0-9]{37}\b", min_length=37, entropy=3.0, severity="high",
          confidence="medium",
          context=("cloudflare", "x-auth-key", "global_api_key"),
          description="Cloudflare global API key"),
    _rule("heroku_api_key", "Heroku", "API Key", CATEGORY_CLOUD,
          r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
          min_length=36, entropy=2.5, severity="high", confidence="medium",
          context=("heroku",), description="Heroku API key (UUID)"),
    _rule("netlify_token", "Netlify", "Access Token", CATEGORY_CLOUD,
          r"\bnfp_[A-Za-z0-9]{30,}\b", min_length=30, severity="high",
          description="Netlify personal access token"),
    _rule("fly_api_token", "Fly.io", "API Token", CATEGORY_CLOUD,
          r"\bfo1_[A-Za-z0-9_-]{30,}\b", min_length=30, severity="high",
          description="Fly.io API token"),
    _rule("render_api_key", "Render", "API Key", CATEGORY_CLOUD,
          r"\brnd_[A-Za-z0-9]{20,}\b", min_length=20, severity="high",
          description="Render API key"),
    _rule("vercel_token", "Vercel", "Access Token", CATEGORY_CLOUD,
          r"\b[A-Za-z0-9]{24}\b", min_length=24, entropy=3.5,
          severity="high", confidence="low", context=("vercel",),
          description="Vercel access token (context matched)"),
    _rule("firebase_server_key", "Firebase", "Server Key", CATEGORY_CLOUD,
          r"\bAAAA[A-Za-z0-9_-]{20,}:APA91b[A-Za-z0-9_-]{60,}\b",
          min_length=80, severity="high",
          description="Firebase Cloud Messaging server key"),
    _rule("supabase_service_role", "Supabase", "Service Role Key",
          CATEGORY_CLOUD,
          r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
          min_length=40, severity="critical", confidence="medium",
          context=("supabase", "service_role", "service-role"),
          description="Supabase JWT (service_role)"),
    _rule("supabase_pat", "Supabase", "Access Token", CATEGORY_CLOUD,
          r"\bsbp_[A-Za-z0-9]{30,}\b", min_length=30, severity="high",
          description="Supabase personal access token"),
    _rule("supabase_url", "Supabase", "Project URL", CATEGORY_CLOUD,
          r"https://[a-z0-9]{15,}\.supabase\.co\b", min_length=30,
          severity="low", publishable=True,
          description="Supabase project URL"),
    _rule("firebase_config", "Firebase", "Project Configuration",
          CATEGORY_CLOUD,
          r"(?i)\b(?:firebaseConfig|firebase_config)\s*[:=]\s*\{[^}]{20,400}\}",
          min_length=30, severity="low", confidence="high",
          publishable=True,
          description="Firebase client configuration object"),
    _rule("algolia_admin_key", "Algolia", "Admin API Key", CATEGORY_CLOUD,
          r"\b[a-f0-9]{32}\b", min_length=32, entropy=3.5, severity="high",
          confidence="medium", context=("algolia", "admin_api_key"),
          description="Algolia admin API key"),
    _rule("mapbox_secret", "Mapbox", "Secret Token", CATEGORY_CLOUD,
          r"\bsk\.[A-Za-z0-9]{40,}\b", min_length=40, severity="high",
          description="Mapbox secret token"),
    _rule("mapbox_public", "Mapbox", "Public Token", CATEGORY_CLOUD,
          r"\bpk\.[A-Za-z0-9]{40,}\b", min_length=40, severity="info",
          publishable=True, description="Mapbox public token"),
]

# ── Payments ──────────────────────────────────────────────────────────────
_PAYMENT_RULES: list[SecretRule] = [
    _rule("stripe_live_secret", "Stripe", "Secret Key", CATEGORY_PAYMENT,
          r"\bsk_live_[0-9A-Za-z]{16,99}\b", min_length=20, severity="critical",
          description="Stripe live secret key"),
    _rule("stripe_test_secret", "Stripe", "Secret Key", CATEGORY_PAYMENT,
          r"\bsk_test_[0-9A-Za-z]{16,99}\b", min_length=20, severity="medium",
          description="Stripe test secret key"),
    _rule("stripe_restricted_key", "Stripe", "Restricted Key", CATEGORY_PAYMENT,
          r"\brk_live_[0-9A-Za-z]{16,99}\b", min_length=20, severity="high",
          description="Stripe restricted key"),
    _rule("stripe_publishable_key", "Stripe", "Publishable Key", CATEGORY_PAYMENT,
          r"\bpk_(?:live|test)_[0-9A-Za-z]{16,99}\b", min_length=20,
          severity="info", publishable=True,
          description="Stripe publishable key"),
    _rule("stripe_webhook_secret", "Stripe", "Webhook Secret", CATEGORY_WEBHOOK,
          r"\bwhsec_[0-9A-Za-z]{16,}\b", min_length=20, severity="critical",
          description="Stripe webhook signing secret"),
    _rule("square_access_token", "Square", "Access Token", CATEGORY_PAYMENT,
          r"\bEAAA[A-Za-z0-9_-]{40,}\b", min_length=44, severity="critical",
          description="Square access token"),
    _rule("square_secret", "Square", "Secret", CATEGORY_PAYMENT,
          r"\bsq0csp-[A-Za-z0-9_-]{20,}\b", min_length=20, severity="critical",
          description="Square application secret"),
    _rule("braintree_token", "Braintree", "Access Token", CATEGORY_PAYMENT,
          r"\baccess_token\$(?:production|sandbox)\$[a-z0-9]{6,}\$[a-f0-9]{32}\b",
          min_length=50, severity="critical",
          description="Braintree access token"),
    _rule("plaid_secret", "Plaid", "Secret", CATEGORY_PAYMENT,
          r"(?i)\bplaid[_\-.]?secret[A-Za-z0-9_.\-]{0,16}\s*[:=]\s*[\"']([A-Za-z0-9]{20,64})[\"']",
          group=1, min_length=20, severity="critical",
          context=("plaid",), description="Plaid API secret"),
    _rule("plaid_access_token", "Plaid", "Access Token", CATEGORY_PAYMENT,
          r"\baccess-(?:sandbox|development|production)-[0-9a-f-]{30,}\b",
          min_length=40, severity="high",
          description="Plaid access token"),
    _rule("coinbase_api_key", "Coinbase", "API Key", CATEGORY_PAYMENT,
          r"(?i)\bcoinbase[A-Za-z0-9_.\-]{0,24}\s*[:=]\s*[\"']([A-Za-z0-9_-]{20,64})[\"']",
          group=1, min_length=20, severity="high", context=("coinbase",),
          description="Coinbase API key"),
    _rule("paypal_client_secret", "PayPal", "Client Secret", CATEGORY_PAYMENT,
          r"(?i)\bpaypal[A-Za-z0-9_.\-]{0,24}secret[A-Za-z0-9_.\-]{0,8}\s*[:=]\s*[\"']([A-Za-z0-9_-]{20,80})[\"']",
          group=1, min_length=20, severity="critical",
          context=("paypal",), description="PayPal client secret"),
]

# ── Communication and webhooks ────────────────────────────────────────────
_COMMS_RULES: list[SecretRule] = [
    _rule("slack_token", "Slack", "Access Token", CATEGORY_COMMS,
          r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b", min_length=12,
          severity="high", description="Slack access token"),
    _rule("slack_webhook", "Slack", "Webhook URL", CATEGORY_WEBHOOK,
          r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,}",
          min_length=50, severity="high", description="Slack incoming webhook"),
    _rule("discord_bot_token", "Discord", "Bot Token", CATEGORY_COMMS,
          r"\b[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}\b",
          min_length=50, severity="critical", description="Discord bot token"),
    _rule("discord_webhook", "Discord", "Webhook URL", CATEGORY_WEBHOOK,
          r"https://(?:discord|discordapp)\.com/api/webhooks/\d+/[A-Za-z0-9_-]+",
          min_length=40, severity="high", description="Discord webhook URL"),
    _rule("teams_webhook", "Microsoft Teams", "Webhook URL", CATEGORY_WEBHOOK,
          r"https://[A-Za-z0-9.-]+\.webhook\.office\.com/[A-Za-z0-9@/_-]{20,}",
          min_length=40, severity="high", description="Microsoft Teams webhook"),
    _rule("telegram_bot_token", "Telegram", "Bot Token", CATEGORY_COMMS,
          r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b", min_length=35,
          severity="high", description="Telegram bot token"),
    _rule("twilio_api_key", "Twilio", "API Key", CATEGORY_COMMS,
          r"\bSK[0-9a-f]{32}\b", min_length=34, severity="high",
          description="Twilio API key"),
    _rule("twilio_account_sid", "Twilio", "Account SID", CATEGORY_COMMS,
          r"\bAC[0-9a-f]{32}\b", min_length=34, severity="low",
          publishable=True, description="Twilio account SID"),
    _rule("twilio_auth_token", "Twilio", "Auth Token", CATEGORY_COMMS,
          r"\b[a-f0-9]{32}\b", min_length=32, entropy=3.0, severity="critical",
          confidence="medium",
          context=("twilio", "auth_token", "authToken"), description="Twilio auth token"),
    _rule("ngrok_token", "ngrok", "Authtoken", CATEGORY_COMMS,
          r"\b[0-9][A-Za-z0-9_]{20,}_[A-Za-z0-9]{10,}\b", min_length=36,
          entropy=3.5, severity="high", confidence="medium",
          context=("ngrok", "authtoken"), description="ngrok authtoken"),
]

# ── Source control, CI and package registries ─────────────────────────────
_VCS_RULES: list[SecretRule] = [
    _rule("github_pat", "GitHub", "Personal Access Token", CATEGORY_VCS,
          r"\bgithub_pat_[A-Za-z0-9_]{40,}\b", min_length=40,
          severity="critical", description="GitHub fine-grained PAT"),
    _rule("github_token", "GitHub", "Access Token", CATEGORY_VCS,
          r"\bgh[pousr]_[A-Za-z0-9]{30,}\b", min_length=30,
          severity="critical", description="GitHub access token"),
    _rule("gitlab_pat", "GitLab", "Personal Access Token", CATEGORY_VCS,
          r"\bglpat-[A-Za-z0-9_-]{20,}\b", min_length=20,
          severity="critical", description="GitLab personal access token"),
    _rule("bitbucket_app_password", "Bitbucket", "App Password", CATEGORY_VCS,
          r"\b[A-Za-z0-9]{32}\b", min_length=32, entropy=3.5,
          severity="high", confidence="medium",
          context=("bitbucket",), description="Bitbucket app password"),
    _rule("npm_token", "npm", "Access Token", CATEGORY_CI,
          r"\bnpm_[A-Za-z0-9]{30,}\b", min_length=30, severity="high",
          description="npm access token"),
    _rule("pypi_token", "PyPI", "Access Token", CATEGORY_CI,
          r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{30,}\b", min_length=40,
          severity="high", description="PyPI API token"),
    _rule("docker_pat", "Docker Hub", "Access Token", CATEGORY_CI,
          r"\bdckr_pat_[A-Za-z0-9_-]{20,}\b", min_length=20,
          severity="high", description="Docker Hub PAT"),
    _rule("sonar_token", "SonarQube", "Token", CATEGORY_CI,
          r"\bsqp_[a-zA-Z0-9]{40}\b", min_length=40, severity="high",
          description="SonarQube token"),
    _rule("jfrog_token", "JFrog", "Access Token", CATEGORY_CI,
          r"\bAKCp[A-Za-z0-9]{50,}\b", min_length=50, severity="high",
          description="JFrog access token"),
]

# ── Observability ─────────────────────────────────────────────────────────
_OBS_RULES: list[SecretRule] = [
    _rule("sentry_dsn", "Sentry", "DSN", CATEGORY_OBS,
          r"https://[0-9a-f]{32}(?::[0-9a-f]{32})?@[A-Za-z0-9.-]+/\d+",
          min_length=40, severity="medium",
          description="Sentry DSN (can inject events)"),
    _rule("sentry_auth_token", "Sentry", "Auth Token", CATEGORY_OBS,
          r"\bsntrys_[A-Za-z0-9_-]{30,}\b", min_length=30, severity="high",
          description="Sentry auth token"),
    _rule("datadog_api_key", "Datadog", "API Key", CATEGORY_OBS,
          r"\b[a-f0-9]{32}\b", min_length=32, entropy=3.0, severity="high",
          confidence="medium", context=("datadog", "dd_api_key", "dd_app_key"),
          description="Datadog API/app key"),
    _rule("newrelic_key", "New Relic", "API Key", CATEGORY_OBS,
          r"\bNRAK-[A-Z0-9]{20,}\b", min_length=24, severity="high",
          description="New Relic API key"),
    _rule("pagerduty_token", "PagerDuty", "API Token", CATEGORY_OBS,
          r"\b[A-Za-z0-9_+-]{20}\b", min_length=20, entropy=3.5,
          severity="high", confidence="low",
          context=("pagerduty", "pd_api_key"), description="PagerDuty API token"),
    _rule("rollbar_token", "Rollbar", "Access Token", CATEGORY_OBS,
          r"\b[a-f0-9]{32}\b", min_length=32, entropy=3.0, severity="medium",
          confidence="medium", context=("rollbar",), description="Rollbar token"),
    _rule("bugsnag_key", "Bugsnag", "API Key", CATEGORY_OBS,
          r"\b[a-f0-9]{32}\b", min_length=32, entropy=3.0, severity="medium",
          confidence="medium", context=("bugsnag",), description="Bugsnag API key"),
]

# ── Email, SMTP and transactional providers ───────────────────────────────
_EMAIL_RULES: list[SecretRule] = [
    _rule("sendgrid_api_key", "SendGrid", "API Key", CATEGORY_EMAIL,
          r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{30,}\b", min_length=40,
          severity="high", description="SendGrid API key"),
    _rule("mailgun_api_key", "Mailgun", "API Key", CATEGORY_EMAIL,
          r"\bkey-[0-9a-zA-Z]{32}\b", min_length=36, severity="high",
          description="Mailgun API key"),
    _rule("mailchimp_api_key", "Mailchimp", "API Key", CATEGORY_EMAIL,
          r"\b[0-9a-f]{32}-us\d{1,2}\b", min_length=35, severity="high",
          description="Mailchimp API key"),
    _rule("postmark_token", "Postmark", "Server Token", CATEGORY_EMAIL,
          r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
          min_length=36, entropy=2.5, severity="high", confidence="medium",
          context=("postmark",), description="Postmark server token"),
    _rule("resend_api_key", "Resend", "API Key", CATEGORY_EMAIL,
          r"\bre_[A-Za-z0-9]{8,}\b", min_length=12, entropy=3.5,
          severity="medium", confidence="medium", context=("resend",),
          description="Resend API key"),
    _rule("sparkpost_api_key", "SparkPost", "API Key", CATEGORY_EMAIL,
          r"\b[0-9a-f]{40}\b", min_length=40, entropy=3.0, severity="high",
          confidence="medium", context=("sparkpost",),
          description="SparkPost API key"),
    _rule("smtp_credentials", "SMTP", "Credentials", CATEGORY_EMAIL,
          r"(?i)\b(?:smtp|mail)[_\-.]?(?:user|username|pass|password|passwd)"
          r"\s*[:=]\s*[\"']([^\"'\r\n]{3,80})[\"']",
          group=1, min_length=3, entropy=2.0, severity="high",
          confidence="medium", context=("smtp", "mail"),
          description="SMTP username or password"),
]

# ── Databases, auth and general secrets ───────────────────────────────────
_GENERAL_RULES: list[SecretRule] = [
    _rule("database_url", "Database", "Connection String", CATEGORY_DB,
          r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|"
          r"amqp|amqps|mssql|oracle|clickhouse|elasticsearch)://"
          r"[^\s\"'<>]{4,}",
          min_length=12, severity="critical", confidence="high",
          validate=lambda v: "@" in v.split("://", 1)[1],
          description="Database connection string with credentials"),
    _rule("basic_auth_url", "Generic", "Basic Auth URL", CATEGORY_AUTH,
          r"\bhttps?://[^/\s:@\"'<>]{1,64}:[^/\s@\"'<>]{1,64}@[^\s\"'<>]{3,}",
          min_length=12, severity="high", confidence="high",
          validate=lambda v: not v.split("://", 1)[1].startswith(("${", "{{"))
          and not is_placeholder_basic_auth(v),
          description="URL embedding HTTP basic-auth credentials"),
    _rule("jwt", "Generic", "JWT", CATEGORY_AUTH,
          r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
          min_length=30, severity="medium", confidence="high",
          decode_jwt=True, description="JSON Web Token"),
    _rule("bearer_token", "Generic", "Bearer Token", CATEGORY_AUTH,
          r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{16,}={0,2})",
          group=1, min_length=16, entropy=3.0, severity="high",
          confidence="medium", description="Bearer token"),
    _rule("private_key", "Generic", "Private Key", CATEGORY_CRYPTO,
          r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----",
          min_length=20, severity="critical",
          description="PEM private key"),
    _rule("oauth_client_secret", "Generic", "OAuth Client Secret", CATEGORY_AUTH,
          r"(?i)\b(?:client[_\-.]?secret|oauth[_\-.]?secret|consumer[_\-.]?secret)"
          r"\s*[:=]\s*[\"']([^\"'\r\n]{12,120})[\"']",
          group=1, min_length=12, entropy=2.5, severity="high",
          confidence="medium", description="OAuth client secret"),
    _rule("oauth_access_token", "Generic", "OAuth Access Token", CATEGORY_AUTH,
          r"(?i)\b(?:access[_\-.]?token|refresh[_\-.]?token|id[_\-.]?token)"
          r"\s*[:=]\s*[\"']([A-Za-z0-9\-._~+/]{16,}={0,2})[\"']",
          group=1, min_length=16, entropy=3.0, severity="high",
          confidence="medium", description="OAuth access/refresh token"),
    _rule("webhook_secret", "Generic", "Webhook Secret", CATEGORY_WEBHOOK,
          r"(?i)\bwebhook[_\-.]?secret\s*[:=]\s*[\"']([^\"'\r\n]{12,120})[\"']",
          group=1, min_length=12, entropy=2.5, severity="high",
          confidence="medium", description="Webhook signing secret"),
    _rule("generic_secret", "Generic", "Assigned Secret", CATEGORY_OTHER,
          r"(?i)\b(?:api[_-]?key|apikey|api[_-]?secret|auth[_-]?key|"
          r"access[_-]?key|secret[_-]?key|private[_-]?key|app[_-]?secret|"
          r"encryption[_-]?key|signing[_-]?key|master[_-]?key|token|secret|"
          r"password|passwd|pwd)\s*[\"']?\s*[:=]\s*[\"']"
          r"([^\"'\s<>]{12,120})[\"']",
          group=1, min_length=12, entropy=3.0, severity="medium",
          confidence="low", description="Generic high-entropy assigned secret"),
]

RULES: tuple[SecretRule, ...] = tuple(
    _AI_RULES + _CLOUD_RULES + _PAYMENT_RULES + _COMMS_RULES
    + _VCS_RULES + _OBS_RULES + _EMAIL_RULES + _GENERAL_RULES
)

#: Extensions that may contain code or configuration worth scanning.
TEXT_SUFFIXES = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte",
    ".json", ".txt", ".map", ".html", ".htm", ".xml", ".yaml", ".yml",
    ".graphql", ".gql", ".css", ".env", ".config", ".conf", ".ini",
}

_PLACEHOLDERS = (
    "example", "sample", "dummy", "placeholder", "changeme", "change_me",
    "your_", "your-", "yourapi", "yourkey", "insert_", "replace_me",
    "redacted", "notreal", "fake_", "xxxx", "todo", "lorem",
    "test_key_here", "secret_here", "key_here",
)

_EXACT_PLACEHOLDERS = frozenset({
    "null", "undefined", "none", "true", "false", "password", "passwd",
    "secret", "token", "apikey", "api_key", "access_token", "bearer",
})

_TRAILING = ",;\\\"'`)]}"


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def is_placeholder(value: str) -> bool:
    """True when *value* looks like documentation filler, not a credential."""
    low = (value or "").strip().lower()
    if not low:
        return True
    if low in _EXACT_PLACEHOLDERS:
        return True
    if any(marker in low for marker in _PLACEHOLDERS):
        return True
    # Documentation hosts embedded in a URL (``http://user:pass@example.com``).
    if "://" in low:
        try:
            host = low.split("://", 1)[1].split("/", 1)[0].rsplit("@", 1)[-1]
        except IndexError:
            host = ""
        from tools.web.javascript.sources import is_example_host

        if host and is_example_host(host.split(":", 1)[0]):
            return True
    # Template / interpolation markers.
    if any(marker in value for marker in ("${", "{{", "}}", "<%", "%>")):
        return True
    # A single repeated character or a strictly ascending run is filler.
    if len(set(low)) <= 2:
        return True
    # All-digit values are identifiers, not secrets.
    if low.isdigit():
        return True
    return False


_GENERIC_USERS = frozenset({
    "username", "user", "user1", "name", "login", "email", "admin", "test",
    "demo", "foo", "bar", "user_name", "youruser",
})
_GENERIC_PASSWORDS = frozenset({
    "password", "passwd", "pass", "pwd", "secret", "token", "changeme",
    "change_me", "admin", "test", "demo", "example", "123456", "password1",
    "letmein", "yourpassword",
})


def is_placeholder_basic_auth(value: str) -> bool:
    """True when a URL's userinfo is generic filler (``user:pass@…``)."""
    try:
        userinfo = value.split("://", 1)[1].split("@", 1)[0]
    except IndexError:
        return False
    user, _, password = userinfo.partition(":")
    user = user.lower()
    password = password.lower()
    if user in _GENERIC_USERS and password in _GENERIC_PASSWORDS:
        return True
    if user and password and user == password and password in _GENERIC_PASSWORDS:
        return True
    return False


def mask(value: str, *, keep: int = 6, tail: int = 4) -> str:
    """Return a redacted form that still identifies the provider format."""
    text = value or ""
    if len(text) <= keep + tail + 2:
        return text[: max(1, keep // 2)] + "…"
    return f"{text[:keep]}…{text[-tail:]}"


def decode_jwt(value: str) -> dict:
    """
    Decode a JWT payload without verifying it.

    This is static decoding of a value that is already present in the
    JavaScript; no request is made and no signature is trusted.
    """
    parts = value.split(".")
    if len(parts) != 3:
        return {}
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload.encode("ascii"))
        data = json.loads(raw.decode("utf-8", errors="ignore"))
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    keys = ("iss", "aud", "sub", "role", "scope", "exp", "iat", "azp", "typ")
    return {key: data[key] for key in keys if key in data}


def _window_has_context(window: str, keywords: Iterable[str]) -> bool:
    low = window.lower()
    compact = re.sub(r"[^a-z0-9]", "", low)
    for keyword in keywords:
        needle = keyword.lower()
        if needle in low:
            return True
        compact_needle = re.sub(r"[^a-z0-9]", "", needle)
        if compact_needle and compact_needle in compact:
            return True
    return False


def fold_string_literals(text: str, limit: int = 6) -> str:
    """
    Join statically resolvable adjacent string literals.

    ``"sk-" + "proj-abc"`` becomes ``"sk-proj-abc"`` so a key split to evade a
    naive scanner is still detected.  The substitution never consumes a
    newline, so line numbers stay accurate.
    """
    pattern = re.compile(
        r"([\"'])([^\"'\r\n]{0,240})\1\s*\+\s*\1([^\"'\r\n]{0,240})\1"
    )
    current = text
    for _ in range(limit):
        updated = pattern.sub(lambda m: f'"{m.group(2)}{m.group(3)}"', current)
        if updated == current:
            break
        current = updated
    return current


def _line_col(text: str, position: int) -> tuple[int, int]:
    line = text.count("\n", 0, position) + 1
    last_newline = text.rfind("\n", 0, position)
    column = position - last_newline
    return line, column


def _trim(value: str) -> str:
    return (value or "").strip().rstrip(_TRAILING)


def scan_text(
    text: str,
    source: str = "",
    *,
    fold: bool = True,
) -> list[dict]:
    """
    Scan one JavaScript/configuration body.

    Returns masked findings only; the raw match is included under ``value`` so
    the caller can decide where it is safe to persist.  Normal consumers write
    ``masked_value`` and keep ``value`` only in the owner-only raw file.
    """
    if not text:
        return []

    body = fold_string_literals(text) if fold else text
    findings: list[dict] = []
    claimed: set[tuple[int, str]] = set()

    for rule in RULES:
        try:
            matches = rule.regex.finditer(body)
        except Exception:
            continue
        for match in matches:
            group = rule.group or 0
            try:
                value = match.group(group) if match.groups() else match.group(0)
            except IndexError:
                continue
            value = _trim(value)
            if len(value) < rule.min_length:
                continue
            if any(char in value for char in (" ", "\t", "\n", "\r")):
                continue
            if is_placeholder(value):
                continue
            if rule.context:
                window = body[max(0, match.start() - 160): match.end() + 160]
                if not _window_has_context(window, rule.context):
                    continue
            entropy = shannon_entropy(value)
            if rule.entropy and entropy < rule.entropy:
                continue
            if getattr(rule, "validate", None) and not rule.validate(value):
                continue

            line, column = _line_col(body, match.start(group))
            claim = (line, value)
            if claim in claimed:
                continue
            claimed.add(claim)

            finding = {
                "rule": rule.name,
                "provider": rule.provider,
                "type": rule.type,
                "category": rule.category,
                "severity": rule.severity,
                "confidence": rule.confidence,
                "publishable": rule.publishable,
                "file": source,
                "line": line,
                "column": column,
                "masked_value": mask(value),
                "length": len(value),
                "entropy": round(entropy, 2),
                "description": rule.description,
                "aliases": list(rule.aliases),
                "value": value,
            }
            if getattr(rule, "decode_jwt", False):
                claims = decode_jwt(value)
                if claims:
                    finding["claims"] = claims
                    role = str(claims.get("role") or "")
                    if role in {"service_role", "admin", "superuser"}:
                        finding["severity"] = "critical"
                        finding["evidence"] = f"JWT role={role}"
                    elif claims.get("iss"):
                        finding["evidence"] = f"JWT iss={claims['iss']}"
            findings.append(finding)

    findings.sort(key=lambda item: (item["line"], item["column"], item["rule"]))
    return findings


def public_view(finding: dict) -> dict:
    """Return a finding with the raw value removed."""
    data = {key: value for key, value in finding.items() if key != "value"}
    return data


def severity_rank(finding: dict) -> int:
    return SEVERITY_ORDER.get(str(finding.get("severity") or ""), 0)
