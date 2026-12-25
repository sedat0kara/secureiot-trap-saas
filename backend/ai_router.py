"""
ai_router.py — Multi-provider AI Analysis Engine
=================================================
Supports three modes:
  • groq   → Groq Cloud API  (BYOK — customer's own key)
  • openai → OpenAI API      (BYOK)
  • ollama → Local Ollama    (Enterprise — zero internet, on-premise)

Usage:
  result = await analyze_attack(attack, mode="groq", api_key="gsk_...")
"""
from __future__ import annotations

import asyncio
import logging
from typing import Literal

import httpx

logger = logging.getLogger("ai_router")

AIMode = Literal["groq", "openai", "ollama"]

# ── System prompt (Turkish output, English input) ─────────────────────────────
SYSTEM_PROMPT = """Sen bir üst düzey IoT Güvenlik Analistisin. 
Sana verilen saldırı verisini analiz edip TÜRKÇE olarak şu 3 başlıkta yanıt ver:

**🔍 Saldırı Özeti:** (2-3 cümle, ne olduğunu anlat)
**⚠️ İstismar Edilen Zafiyet:** (CVE numarası varsa ekle, teknik detay ver)
**🛡️ Acil Önlemler:** (3 madde halinde, uygulanabilir öneriler)

Yanıtın NET, KISA ve TEKNİK olsun. Markdown formatını koru."""

def _build_prompt(attack: dict) -> str:
    return f"""Aşağıdaki IoT saldırısını analiz et:

- Saldırı Türü:   {attack.get('attack_type', 'Unknown')}
- Protokol:       {attack.get('protocol', 'Unknown')}
- Kaynak IP:      {attack.get('src_ip', 'Unknown')} ({attack.get('src_country', 'Unknown')})
- Hedef Port:     {attack.get('port', 'Unknown')} ({attack.get('service', 'Unknown')})
- CVSS Skoru:     {attack.get('cvss', 'N/A')}
- Severity:       {attack.get('severity', 'Unknown').upper()}
- Payload:        {(attack.get('payload') or 'None')[:300]}
- Honey Mode:     {'Evet — Saldırgan tuzağa düştü!' if attack.get('is_honey') else 'Hayır'}
"""


# ── Provider implementations ──────────────────────────────────────────────────

async def _analyze_groq(prompt: str, api_key: str) -> str:
    async with httpx.AsyncClient(timeout=30.0) as client:
        r = await client.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type":  "application/json",
            },
            json={
                "model": "llama-3.1-8b-instant",
                "messages": [
                    {"role": "system",  "content": SYSTEM_PROMPT},
                    {"role": "user",    "content": prompt},
                ],
                "temperature": 0.3,
                "max_tokens":  600,
            },
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]


async def _analyze_openai(prompt: str, api_key: str) -> str:
    async with httpx.AsyncClient(timeout=30.0) as client:
        r = await client.post(
            "https://api.openai.com/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type":  "application/json",
            },
            json={
                "model": "gpt-4o-mini",
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user",   "content": prompt},
                ],
                "temperature": 0.3,
                "max_tokens":  600,
            },
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]


async def _analyze_ollama(prompt: str, model: str = "llama3:8b") -> str:
    """Calls local Ollama instance — zero internet, enterprise-grade privacy."""
    ollama_url = "http://ollama:11434"   # Docker service name
    async with httpx.AsyncClient(timeout=120.0) as client:
        r = await client.post(
            f"{ollama_url}/api/chat",
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user",   "content": prompt},
                ],
                "stream": False,
                "options": {"temperature": 0.3, "num_predict": 600},
            },
        )
        r.raise_for_status()
        return r.json()["message"]["content"]


# ── Offline fallback library ───────────────────────────────────────────────────
OFFLINE_FALLBACK: dict[str, str] = {
    "Brute Force SSH": """**🔍 Saldırı Özeti:** Saldırgan, SSH servisine (Port 2222) sistematik parola deneme saldırısı gerçekleştirmiştir. Otomatik araçlar (Hydra/Medusa) kullanılarak yaygın parola listeleri denenmektedir.

**⚠️ İstismar Edilen Zafiyet:** CVE-2023-38408 — OpenSSH'ın parola tabanlı kimlik doğrulama mekanizması. Saldırgan, hesap kilitleme politikasının yokluğundan yararlanmaktadır.

**🛡️ Acil Önlemler:**
• Parola tabanlı SSH kimlik doğrulamayı devre dışı bırakın, yalnızca anahtar tabanlı auth kullanın
• fail2ban ile 3 başarısız deneme sonrası IP engelleme aktif edin
• SSH portunu 22'den özel bir porta taşıyın (port knocking)""",

    "MQTT Protocol Abuse": """**🔍 Saldırı Özeti:** Saldırgan kimlik doğrulama gerektirmeyen MQTT broker'a anonim bağlantı kurarak tüm topic'leri (#) abone olmuştur. Bu durum tüm IoT mesajlaşma trafiğinin ifşasına yol açabilir.

**⚠️ İstismar Edilen Zafiyet:** CVE-2021-35394 — Kimlik doğrulamasız MQTT broker erişimi. Saldırgan payload enjeksiyonu ve man-in-the-middle saldırısı gerçekleştirebilir.

**🛡️ Acil Önlemler:**
• MQTT broker'da username/password zorunlu kılın (mosquitto.conf: allow_anonymous false)
• TLS şifreleme aktif edin (port 8883)
• Topic bazlı ACL (Access Control List) yapılandırın""",

    "Telnet Default Creds": """**🔍 Saldırı Özeti:** Saldırgan, IoT cihazın Telnet servisine fabrika varsayılan kimlik bilgileriyle (admin:admin, root:root) erişim sağlamaya çalışmıştır.

**⚠️ İstismar Edilen Zafiyet:** CWE-1392 — Varsayılan kimlik bilgileri kullanımı. Mirai botnet'in birincil enfeksiyon vektörü olan bu zafiyet, dünya genelinde milyonlarca IoT cihazını etkiler.

**🛡️ Acil Önlemler:**
• Telnet servisini tamamen devre dışı bırakın, SSH kullanın
• Tüm varsayılan parolaları güçlü, benzersiz parolalarla değiştirin
• Cihazın internet erişimini VPN/VLAN ile sınırlandırın""",

    "HTTP Admin Probe": """**🔍 Saldırı Özeti:** Saldırgan, web tabanlı yönetim paneline otomatik tarama aracıyla erişmeye çalışmaktadır. /admin, /shell, /.env gibi kritik endpoint'ler hedef alınmıştır.

**⚠️ İstismar Edilen Zafiyet:** OWASP A05:2021 — Güvenlik Yanlış Yapılandırması. Saldırgan varsayılan admin panellerini ve hassas yapılandırma dosyalarını keşfetmeye çalışmaktadır.

**🛡️ Acil Önlemler:**
• Yönetim paneline erişimi whitelist IP ile kısıtlayın
• Rate limiting ve CAPTCHA ekleyin
• Tüm hassas endpoint'leri /robots.txt'den gizleyin, 404 yerine 403 döndürün""",
}


# ── Public interface ──────────────────────────────────────────────────────────
async def analyze_attack(
    attack:  dict,
    mode:    AIMode = "groq",
    api_key: str    = "",
    model:   str    = "llama3:8b",
) -> dict:
    """
    Returns:
        {"analysis": str, "mode": str, "source": "live"|"offline"}
    """
    prompt = _build_prompt(attack)
    attack_type = attack.get("attack_type", "")

    try:
        if mode == "groq":
            if not api_key:
                raise ValueError("Groq API key required")
            text = await _analyze_groq(prompt, api_key)
        elif mode == "openai":
            if not api_key:
                raise ValueError("OpenAI API key required")
            text = await _analyze_openai(prompt, api_key)
        elif mode == "ollama":
            text = await _analyze_ollama(prompt, model)
        else:
            raise ValueError(f"Unknown AI mode: {mode}")

        logger.info(f"✅ AI analysis [{mode}] for {attack_type}")
        return {"analysis": text, "mode": mode, "source": "live"}

    except Exception as e:
        logger.warning(f"⚠️ AI [{mode}] failed: {e} — falling back to offline library")
        fallback = OFFLINE_FALLBACK.get(attack_type)
        if not fallback:
            # Generic fallback
            fallback = f"""**🔍 Saldırı Özeti:** {attack_type} saldırısı tespit edildi. Kaynak: {attack.get('src_ip')} ({attack.get('src_country')}).

**⚠️ İstismar Edilen Zafiyet:** CVSS {attack.get('cvss', 'N/A')} — {attack.get('protocol')} protokolü üzerinden erişim denemesi.

**🛡️ Acil Önlemler:**
• İlgili portu güvenlik duvarında kısıtlayın
• Anomali tabanlı IDS/IPS sistemini aktif edin
• Saldırı kaynağı IP'yi blocklist'e ekleyin"""

        return {"analysis": fallback, "mode": mode, "source": "offline"}
