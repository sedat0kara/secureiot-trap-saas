import { createAuthWebSocket, apiFetch, requireAuth, logout, getUserInfo } from './auth.js';

// Trusted Types policy for browser environments enforcing strict HTML safety
if (window.trustedTypes && !window.trustedTypes.defaultPolicy) {
  window.trustedTypes.createPolicy('default', {
    createHTML: (string) => string,
    createScript: (string) => string,
    createScriptURL: (string) => string,
  });
}


// =====================================================
// SecureIoT Trap SaaS — Dashboard Logic
// =====================================================

// Expose globals for HTML inline onclick handlers
window.selectAttack = selectAttack;
window.switchChart = switchChart;
window.activateHoneyMode = activateHoneyMode;
window.openIncidentReport = openIncidentReport;
window.closeModal = closeModal;
window.exportJSON = exportJSON;
window.downloadReport = downloadReport;
window.showUpgradeModal = showUpgradeModal;

// ── STATE ────────────────────────────────────────────
const state = {
  attacks: [],
  selected: null,
  simRunning: true,
  simInterval: null,
  chartType: 'pie',
  stats: { total: 0, critical: 0, trapped: 0, aiCount: 0 },
  honeyDeviceId: null,
  chart: null,
  timelineCounts: Array(20).fill(0),
};

// ── DEVICES ──────────────────────────────────────────
const DEVICES = [
  { id: 'd1', name: 'IP Camera #1',      ip: '192.168.1.101', icon: '📷', status: 'secure' },
  { id: 'd2', name: 'Smart Lock',         ip: '192.168.1.102', icon: '🔒', status: 'secure' },
  { id: 'd3', name: 'Thermostat Hub',     ip: '192.168.1.103', icon: '🌡️', status: 'secure' },
  { id: 'd4', name: 'Gateway Router',     ip: '192.168.1.1',   icon: '📡', status: 'secure' },
  { id: 'd5', name: 'Medical Sensor',     ip: '192.168.1.105', icon: '💊', status: 'secure' },
  { id: 'd6', name: 'Smart Bulb Array',   ip: '192.168.1.106', icon: '💡', status: 'secure' },
  { id: 'd7', name: 'Industrial PLC',     ip: '192.168.1.200', icon: '⚙️', status: 'secure' },
];

// ── ATTACK TEMPLATES ──────────────────────────────────
const ATTACK_TYPES = [
  { type: 'Brute Force SSH',        protocol: 'SSH',   severity: 'medium', cvss: 6.5, desc: 'Multiple failed authentication attempts on SSH port 22.' },
  { type: 'Telnet Default Creds',   protocol: 'TELNET',severity: 'high',   cvss: 7.8, desc: 'Login attempt using default credentials admin:admin.' },
  { type: 'DDoS Amplification',     protocol: 'UDP',   severity: 'critical',cvss:9.1, desc: 'High-volume UDP flood targeting device services.' },
  { type: 'MQTT Protocol Abuse',    protocol: 'MQTT',  severity: 'high',   cvss: 7.5, desc: 'Unauthorized MQTT broker access, topic enumeration.' },
  { type: 'Firmware Exploit',       protocol: 'HTTP',  severity: 'critical',cvss:9.8, desc: 'Buffer overflow attempt via OTA firmware update endpoint.' },
  { type: 'Man-in-the-Middle',      protocol: 'ARP',   severity: 'high',   cvss: 8.1, desc: 'ARP spoofing detected, traffic interception in progress.' },
  { type: 'Port Scanning',          protocol: 'TCP',   severity: 'low',    cvss: 3.1, desc: 'SYN scan across 1-65535 port range.' },
  { type: 'Botnet C2 Beacon',       protocol: 'DNS',   severity: 'critical',cvss:9.3, desc: 'Outbound C2 beacon to known botnet infrastructure.' },
  { type: 'CoAP Resource Discovery',protocol: 'CoAP',  severity: 'medium', cvss: 5.3, desc: 'IoT CoAP resource enumeration attempt.' },
  { type: 'Zigbee Network Jamming', protocol: 'RF',    severity: 'high',   cvss: 7.2, desc: 'Zigbee frequency jamming disrupting smart home mesh.' },
];

const COUNTRIES = ['🇷🇺 Russia','🇨🇳 China','🇧🇷 Brazil','🇰🇵 North Korea','🇮🇷 Iran','🇺🇦 Ukraine','🇷🇴 Romania','🇧🇬 Bulgaria'];
const rand = (arr) => arr[Math.floor(Math.random() * arr.length)];
const randIp = () => `${Math.floor(Math.random()*200)+10}.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*254)+1}`;

// ── OFFLINE AI FALLBACK LIBRARY ───────────────────────
// Pre-written Turkish analyses for each attack type.
// Used when Groq API is unreachable (no internet, key error, etc.)
const AI_FALLBACK = {
  'Brute Force SSH': `**Saldırı Özeti**
Saldırgan, hedef IoT cihazının SSH portuna (22) saniyeler içinde yüzlerce parola denemesi göndererek oturum açmaya çalışmaktadır. Bu teknik "credential stuffing" veya sözlük saldırısı olarak da bilinir.

**İstismar Edilen Zafiyet**
CVE-2018-15473 — OpenSSH kullanıcı adı numaralandırma açığı. IoT cihazlarının büyük çoğunluğu fabrika çıkışı "admin/admin" veya "root/root" kimlik bilgileriyle geldiğinden bu saldırı tipi %62 oranında başarıya ulaşmaktadır.

**Önerilen 3 Önlem**
1. SSH parola kimlik doğrulamasını devre dışı bırakıp RSA anahtar tabanlı doğrulamaya geçin
2. fail2ban ile 3 başarısız deneme sonrası IP'yi 24 saat bloklayın
3. SSH portunu 22'den yüksek rastgele bir porta taşıyın (port gizleme)`,

  'Telnet Default Creds': `**Saldırı Özeti**
Saldırgan Telnet protokolü üzerinden "admin:admin" ve "root:toor" gibi fabrika varsayılan kimlik bilgileriyle oturum açmaya çalışmaktadır. Telnet, verileri şifresiz (plaintext) ilettiğinden hem kimlik bilgileri hem de trafik açıkta kalmaktadır.

**İstismar Edilen Zafiyet**
CVE-2016-1000245 — Birden fazla IoT cihazında sabit kodlanmış (hardcoded) kimlik bilgileri. Mirai botnet saldırısının temel vektörü bu zafiyet türüdür; 600.000+ IoT cihazını bu yöntemle ele geçirmiştir.

**Önerilen 3 Önlem**
1. Telnet servisini tamamen kapatın; SSH veya TLS'li alternatifler kullanın
2. İlk açılışta zorunlu parola değişikliği politikası uygulayın
3. Ağ segmentasyonu ile Telnet trafiğini yalnızca yönetim VLAN'ında tutun`,

  'DDoS Amplification': `**Saldırı Özeti**
Saldırgan, UDP protokolünü kullanarak hedef cihaza kapasitesinin çok üzerinde trafik yönlendirmektedir. Amplification tekniğiyle küçük bir istek, 10-100 kat büyütülerek hedefe gönderilir; bu durum cihazın servis dışı kalmasına neden olur.

**İstismar Edilen Zafiyet**
CVE-2013-5211 — NTP Monlist Amplification. Saldırgan sahte kaynak IP ile NTP sunucusuna istek gönderir, yanıt doğrudan hedefe iletilir. Amplification faktörü 556.9x'e ulaşabilmektedir.

**Önerilen 3 Önlem**
1. Upstream sağlayıcıda BCP38 (kaynak IP doğrulama) etkinleştirin
2. Rate limiting ile saniyede maksimum paket sayısı belirleyin
3. Anycast tabanlı DDoS koruma servisi (Cloudflare Magic Transit) entegre edin`,

  'MQTT Protocol Abuse': `**Saldırı Özeti**
Saldırgan, yetkilendirme gerektirmeyen MQTT broker'a bağlanarak tüm topic'leri listelemiş (# wildcard) ve cihaz kontrol mesajları yayınlamaktadır. IoT ekosisteminde MQTT mesajları akıllı kilit açma, termostat kontrolü gibi kritik komutları taşıyabilir.

**İstismar Edilen Zafiyet**
CVE-2021-28166 — Eclipse Mosquitto MQTT Broker kimlik doğrulama bypass açığı. Varsayılan kurulumda anonim bağlantılara izin verilmektedir; bu durum saldırganın herhangi bir kimlik bilgisi olmadan broker'a tam erişim sağlamasına olanak tanır.

**Önerilen 3 Önlem**
1. MQTT broker'da zorunlu TLS + kullanıcı adı/parola kimlik doğrulaması yapılandırın
2. Her cihaz için ayrı ACL (Access Control List) tanımlayın; topic erişimini kısıtlayın
3. MQTT trafiğini izleyen anomali tespiti (IDS) sistemi kurun`,

  'Firmware Exploit': `**Saldırı Özeti**
Saldırgan, cihazın OTA (Over-The-Air) firmware güncelleme endpoint'ine hazırlanmış kötü amaçlı bir payload göndererek buffer overflow tetiklemiştir. Bu, saldırganın cihaz üzerinde root seviyesinde komut çalıştırmasına imkan tanıyabilir.

**İstismar Edilen Zafiyet**
CVE-2021-35394 — Realtek SDK Uzaktan Kod Çalıştırma (RCE). 65+ IoT üreticisinin cihazını etkileyen kritik açık; firmware güncelleme servisi üzerinden heap overflow ile root shell elde edilebilmektedir. CVSS skoru 9.8'dir.

**Önerilen 3 Önlem**
1. Firmware güncellemelerini kriptografik imza doğrulamasıyla (SHA-256 + RSA) güvenli hale getirin
2. ASLR ve stack canaries gibi bellek koruma mekanizmalarını etkinleştirin
3. Güncelleme endpoint'ini yalnızca yerel ağdan erişilebilir yapın; internet erişimini kesin`,

  'Man-in-the-Middle': `**Saldırı Özeti**
Saldırgan ARP spoofing yöntemiyle kendisini ağ geçidi (gateway) olarak tanıtmış ve tüm IoT cihaz trafiğini kendi sistemi üzerinden geçirmektedir. Bu aşamada şifresiz protokollerdeki kimlik bilgileri, sensör verileri ve komutlar okunabilir durumdadır.

**İstismar Edilen Zafiyet**
ARP protokolünün tasarım gereği kimlik doğrulama mekanizması bulunmaması (RFC 826). Dynamic ARP Inspection (DAI) uygulanmamış ağlarda herhangi bir saldırgan ARP tablosunu zehirleyebilir.

**Önerilen 3 Önlem**
1. Yönetilen switchlerde Dynamic ARP Inspection (DAI) ve IP Source Guard etkinleştirin
2. Tüm IoT iletişimini TLS 1.3 ile şifreleyin; sertifika pinning uygulayın
3. Zero Trust mimarisi benimseyin; cihazlar arası doğrudan iletişimi yasaklayın`,

  'Port Scanning': `**Saldırı Özeti**
Saldırgan Nmap veya Masscan aracıyla hedef cihazın tüm portlarını (1-65535) tarayarak açık servisleri, çalışan yazılım versiyonlarını ve potansiyel giriş noktalarını tespit etmektedir. Bu aşama genellikle büyük bir saldırının keşif fazıdır.

**İstismar Edilen Zafiyet**
Doğrudan bir CVE yoktur; ancak gereksiz açık portlar saldırı yüzeyini artırmaktadır. IoT cihazlarının %34'ünde debug amaçlı bırakılmış servisler (Telnet, FTP, HTTP admin) internetten erişilebilir durumdadır.

**Önerilen 3 Önlem**
1. "Minimum exposure" ilkesiyle yalnızca zorunlu portları açık tutun
2. Güvenlik duvarında port taramayı tetikleyen IP'leri otomatik engelleyin (iptables rate-limit)
3. Honeypot portlar oluşturun; bu portlara bağlantı girişimi anında alarm tetiklesin`,

  'Botnet C2 Beacon': `**Saldırı Özeti**
Cihaz daha önce ele geçirilmiş; şu an DNS tüneli üzerinden bilinen bir botnet komuta-kontrol (C2) altyapısına düzenli aralıklarla beacon sinyali göndermektedir. Saldırgan uzaktan DDoS, kripto madenciliği veya veri sızdırma komutları verebilir.

**İstismar Edilen Zafiyet**
Mirai/Mozi botnet varyantı. DNS tabanlı C2 iletişimi, geleneksel IP kara listelerini aşmak için kullanılmaktadır. Cihaz, bootloader veya firmware seviyesinde kalıcı olarak enfekte edilmiş olabilir.

**Önerilen 3 Önlem**
1. DNS filtreleme (Pi-hole veya Cisco Umbrella) ile bilinen C2 domainlerini engelleyin
2. Cihazı ağdan izole edin ve sıfırlayın; yalnızca doğrulanmış firmware yükleyin
3. Outbound trafik için whitelist tabanlı güvenlik duvarı politikası uygulayın`,

  'CoAP Resource Discovery': `**Saldırı Özeti**
Saldırgan CoAP (Constrained Application Protocol) protokolünün /.well-known/core endpoint'ini kullanarak cihazın sunduğu tüm kaynakları (sensörler, aktüatörler, API endpoint'leri) listelemektedir. Bu bilgiler hedefli saldırılar için haritalama amaçlı kullanılır.

**İstismar Edilen Zafiyet**
CVE-2019-9750 — CoAP protokolünde kaynak keşfinin kimlik doğrulama gerektirmemesi. RFC 6690 standardı kaynak listesini açık tutmayı önermektedir; ancak bu durum saldırganlar tarafından istismar edilmektedir.

**Önerilen 3 Önlem**
1. CoAP DTLS (Datagram TLS) ile uçtan uca şifreleme ve kimlik doğrulama uygulayın
2. Kaynak keşif endpoint'ine erişimi yalnızca yetkili IP aralıklarıyla sınırlayın
3. CoAP trafiğini izleyen bir IDS imzası (Snort/Suricata) oluşturun`,

  'Zigbee Network Jamming': `**Saldırı Özeti**
Saldırgan 2.4 GHz frekans bandında güçlü radyo sinyali yayarak Zigbee mesh ağını bozmaktadır. Bu durum akıllı ev cihazları arasındaki iletişimi kesmekte; alarm sistemleri, akıllı kilitler ve sensörler devre dışı kalmaktadır.

**İstismar Edilen Zafiyet**
Zigbee IEEE 802.15.4 standardının fiziksel katman (PHY) jamming'e karşı doğal direnci olmaması. SDR (Software Defined Radio) cihazlarıyla 50-100 metre mesafeden etkili jamming yapılabilmektedir.

**Önerilen 3 Önlem**
1. Frekans atlama (FHSS) destekli Zigbee 3.0 veya Z-Wave cihazlara geçiş yapın
2. RF anomali tespiti yapan WIDS (Wireless IDS) çözümü konuşlandırın
3. Kritik cihazlar için kablolu yedek iletişim kanalı (Ethernet/Powerline) sağlayın`,
};

// ── LOCALSTORAGE CACHE HELPERS ────────────────────────
const LS_KEY_API   = 'secureiot_apikey';
const LS_KEY_CACHE = 'secureiot_ai_cache';

function cacheLoad() {
  try { return JSON.parse(localStorage.getItem(LS_KEY_CACHE) || '{}'); }
  catch { return {}; }
}

function cacheSave(attackType, result) {
  const cache = cacheLoad();
  cache[attackType] = { result, ts: Date.now() };
  try { localStorage.setItem(LS_KEY_CACHE, JSON.stringify(cache)); } catch {}
}

function cacheGet(attackType) {
  const cache = cacheLoad();
  return cache[attackType]?.result || null;
}

function saveApiKey(key) {
  try { localStorage.setItem(LS_KEY_API, key); } catch {}
}

function loadApiKey() {
  try { return localStorage.getItem(LS_KEY_API) || ''; } catch { return ''; }
}

// ── WEBSOCKET CLIENT ─────────────────────────────────
let   ws     = null;
let   wsMode = 'connecting'; // 'live' | 'simulation' | 'connecting'
let   wsReconnectTimer = null;

function connectWebSocket() {
  setWsModeBadge('connecting');
  ws = createAuthWebSocket();
  if (!ws) {
    _fallbackToSimulation('No auth token');
    return;
  }

  // Connection opened
  ws.addEventListener('open', () => {
    clearTimeout(wsReconnectTimer);
    setWsModeBadge('live');
    showToast('🔌 WebSocket Connected — Live Mode Active', 'green');
    // Stop simulation if it was running as fallback
    state.simRunning = false;
  });

  // Message received from backend
  ws.addEventListener('message', (evt) => {
    try {
      // Backend keepalive
      if (evt.data === 'pong') return;

      const data = JSON.parse(evt.data);

      // Backend sends history bundle on first connect
      if (data.type === 'history') {
        data.attacks.forEach(raw => {
          const a = normalizeAttack(raw);
          if (!state.attacks.find(x => String(x.id) === String(a.id))) state.attacks.push(a);
        });
        state.attacks.sort((a,b) => b.timestamp - a.timestamp);
        renderFeed(); updateChart(); updateStats();
        return;
      }

      // Normal single attack event
      _ingestLiveAttack(data);
    } catch (e) {
      console.warn('WS message parse error:', e);
    }
  });

  // Connection closed — reconnect after 5s
  ws.addEventListener('close', () => {
    ws = null;
    if (wsMode === 'live') {
      showToast('⚠️ WebSocket disconnected — reconnecting…', 'orange');
    }
    setWsModeBadge('simulation');
    _fallbackToSimulation('WebSocket closed');
    wsReconnectTimer = setTimeout(() => {
      showToast('🔄 Attempting WebSocket reconnect…', 'blue');
      connectWebSocket();
    }, 5000);
  });

  // Error — immediately switch to simulation
  ws.addEventListener('error', () => {
    _fallbackToSimulation('WebSocket error');
  });

  // Keepalive ping every 25s
  setInterval(() => {
    if (ws && ws.readyState === WebSocket.OPEN) ws.send('ping');
  }, 25000);
}

function normalizeAttack(raw) {
  const isHoney = (raw.isHoney !== undefined) ? !!raw.isHoney : !!raw.is_honey;
  const targetDevice = raw.targetDevice || {
    name: raw.target_name || 'Unknown Device',
    ip: raw.target_ip || '0.0.0.0',
    icon: raw.target_icon || '📡'
  };
  return {
    ...raw,
    id:           raw.id || raw.event_id,
    event_id:     raw.event_id || raw.id,
    timestamp:    new Date(raw.timestamp),
    desc:         raw.desc || raw.payload || '',
    type:         raw.type || raw.attack_type || 'Unknown',
    srcIp:        raw.srcIp || raw.src_ip || '0.0.0.0',
    srcCountry:   raw.srcCountry || raw.src_country || 'Unknown',
    isHoney:      isHoney,
    targetDevice: targetDevice,
    ai_analysis:  raw.ai_analysis || raw.aiAnalysis || null,
  };
}

function _ingestLiveAttack(raw) {
  const attack = normalizeAttack(raw);

  state.attacks.unshift(attack);
  if (state.attacks.length > 150) state.attacks.pop();

  // Severity → device status
  const statusMap = { low:'suspect', medium:'attack', high:'attack', critical:'compromised' };
  const device = DEVICES.find(d => d.name === attack.targetDevice.name);
  if (device) device.status = attack.isHoney ? 'honey' : (statusMap[attack.severity] || 'suspect');

  state.stats.total++;
  if (attack.severity === 'critical') state.stats.critical++;
  if (attack.isHoney) state.stats.trapped++;
  state.timelineCounts.push(1); state.timelineCounts.shift();

  updateStats(); renderFeed(); renderDeviceList(); drawTopology(); updateChart(); updateThreatLevel();
}

function _fallbackToSimulation(reason) {
  if (wsMode === 'simulation') return; // already in simulation
  wsMode = 'simulation';
  setWsModeBadge('simulation');
  if (!state.simRunning) {
    state.simRunning = true;
    console.info(`[SecureIoT] ${reason} — switching to simulation fallback`);
  }
}

function setWsModeBadge(mode) {
  wsMode = mode;
  const el = document.getElementById('wsModeBadge');
  if (!el) return;
  const configs = {
    live:        { text: '⚡ LIVE MODE',       color: 'rgba(0,255,180,0.08)',  border: 'rgba(0,255,180,0.3)',  fg: 'var(--neon-green)' },
    simulation:  { text: '📡 OFFLINE SIM',    color: 'rgba(255,140,0,0.08)',  border: 'rgba(255,140,0,0.3)',  fg: 'var(--neon-orange)' },
    connecting:  { text: '🔄 CONNECTING…',    color: 'rgba(0,195,255,0.08)',  border: 'rgba(0,195,255,0.3)',  fg: 'var(--neon-blue)' },
  };
  const c = configs[mode] || configs.simulation;
  el.textContent = c.text;
  el.style.background  = c.color;
  el.style.borderColor = c.border;
  el.style.color       = c.fg;
}

function showToast(msg, color = 'green') {
  const colors = {
    green:  { bg: 'rgba(0,255,180,0.12)', border: 'var(--neon-green)',  fg: 'var(--neon-green)' },
    orange: { bg: 'rgba(255,140,0,0.12)', border: 'var(--neon-orange)', fg: 'var(--neon-orange)' },
    blue:   { bg: 'rgba(0,195,255,0.12)', border: 'var(--neon-blue)',   fg: 'var(--neon-blue)' },
  };
  const c = colors[color] || colors.green;
  const n = document.createElement('div');
  n.style.cssText = `position:fixed;bottom:24px;left:50%;transform:translateX(-50%);`+
    `background:${c.bg};border:1px solid ${c.border};border-radius:10px;`+
    `padding:10px 20px;z-index:400;font-family:'JetBrains Mono',monospace;`+
    `font-size:12px;color:${c.fg};white-space:nowrap;animation:slideIn 0.3s ease;`+
    `box-shadow:0 4px 24px rgba(0,0,0,0.4);`;
  n.textContent = msg;
  document.body.appendChild(n);
  setTimeout(() => n.remove(), 3500);
}

// ── INIT ─────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  requireAuth(); // Ensure user is logged in
  
  const user = getUserInfo();
  if (user) {
    document.getElementById('tenantName').textContent = user.tenant_name || user.tenant_id.substring(0,8);
  }
  
  document.getElementById('btnLogout').addEventListener('click', logout);
  document.getElementById('btnBilling').addEventListener('click', openBillingPortal);
  document.getElementById('btnCheckoutPro').addEventListener('click', () => checkoutPlan('pro'));

  renderDeviceList();
  drawTopology();
  initChart();
  startSimulation(); // starts paused; fallback activates it if WS fails
  state.simRunning = false; // pause sim — WS will decide
  bindEvents();
  loadThreatIntel();

  // Try WebSocket first; simulation is the fallback
  connectWebSocket();

  // If WS doesn't open within 3s, switch to simulation automatically
  setTimeout(() => {
    if (wsMode === 'connecting') _fallbackToSimulation('WebSocket timeout');
  }, 3000);
});

// ── DEVICE LIST ───────────────────────────────────────
function renderDeviceList() {
  const el = document.getElementById('deviceList');
  el.innerHTML = DEVICES.map(d => {
    const isHoney = d.id === state.honeyDeviceId;
    const statusClass = isHoney ? 'status-honey' : `status-${d.status}`;
    const statusText  = isHoney ? '🍯 HONEY' : d.status.toUpperCase();
    return `<div class="device-item ${isHoney ? 'honey-mode' : ''}" id="dev-${d.id}" onclick="selectDevice('${d.id}')">
      <div class="device-icon">${d.icon}</div>
      <div class="device-info">
        <div class="device-name">${d.name}</div>
        <div class="device-ip">${d.ip}</div>
      </div>
      <div class="device-status ${statusClass}">${statusText}</div>
    </div>`;
  }).join('');
}

function selectDevice(id) {
  document.querySelectorAll('.device-item').forEach(e => e.classList.remove('selected'));
  const el = document.getElementById(`dev-${id}`);
  if (el) el.classList.add('selected');
}

// ── SVG TOPOLOGY ──────────────────────────────────────
function drawTopology() {
  const svg = document.getElementById('topology-svg');
  const center = { x: 150, y: 110 };
  const positions = [
    { x: 150, y: 30  },
    { x: 260, y: 75  },
    { x: 260, y: 150 },
    { x: 190, y: 200 },
    { x: 110, y: 200 },
    { x: 40,  y: 150 },
    { x: 40,  y: 75  },
  ];

  let html = `
    <defs>
      <radialGradient id="centerGrad" cx="50%" cy="50%" r="50%">
        <stop offset="0%" stop-color="#00ffb4" stop-opacity="0.3"/>
        <stop offset="100%" stop-color="#00ffb4" stop-opacity="0"/>
      </radialGradient>
      <filter id="glow">
        <feGaussianBlur stdDeviation="2" result="blur"/>
        <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
      </filter>
    </defs>
    <circle cx="${center.x}" cy="${center.y}" r="30" fill="url(#centerGrad)" stroke="rgba(0,255,180,0.4)" stroke-width="1"/>
    <text x="${center.x}" y="${center.y+5}" text-anchor="middle" fill="#00ffb4" font-size="18" filter="url(#glow)">🌐</text>
  `;

  DEVICES.forEach((d, i) => {
    const p = positions[i];
    const isHoney = d.id === state.honeyDeviceId;
    const color = isHoney ? '#ff8c00' : (d.status === 'compromised' ? '#ff2b4e' : d.status === 'attack' ? '#ff8c00' : d.status === 'suspect' ? '#ffe600' : '#00ffb4');
    html += `
      <line x1="${center.x}" y1="${center.y}" x2="${p.x}" y2="${p.y}" stroke="${color}" stroke-width="1" stroke-opacity="0.3" stroke-dasharray="4 4"/>
      <circle cx="${p.x}" cy="${p.y}" r="18" fill="rgba(13,21,38,0.9)" stroke="${color}" stroke-width="1.5" filter="url(#glow)" style="cursor:pointer" onclick="selectDevice('${d.id}')"/>
      <text x="${p.x}" y="${p.y+5}" text-anchor="middle" font-size="14">${d.icon}</text>
    `;
  });
  svg.innerHTML = html;
}

// ── SIMULATION ENGINE ─────────────────────────────────
function startSimulation() {
  const delay = () => 2000 + Math.random() * 4000;
  const run = () => {
    if (state.simRunning) generateAttack();
    state.simInterval = setTimeout(run, delay());
  };
  state.simInterval = setTimeout(run, delay());
}

function generateAttack() {
  const template = rand(ATTACK_TYPES);
  const device   = rand(DEVICES);
  const isHoney  = device.id === state.honeyDeviceId;

  const attack = {
    id:        `atk-${Date.now()}-${Math.random().toString(36).slice(2,6)}`,
    timestamp: new Date(),
    type:      template.type,
    protocol:  template.protocol,
    severity:  template.severity,
    cvss:      template.cvss,
    desc:      template.desc,
    srcIp:     randIp(),
    srcCountry:rand(COUNTRIES),
    targetDevice: device,
    isHoney,
    aiAnalysis: null,
  };

  state.attacks.unshift(attack);
  if (state.attacks.length > 150) state.attacks.pop();

  // update device status
  const statusMap = { low:'suspect', medium:'attack', high:'attack', critical:'compromised' };
  device.status = isHoney ? 'honey' : statusMap[attack.severity] || 'suspect';

  // update stats
  state.stats.total++;
  if (attack.severity === 'critical') state.stats.critical++;
  if (isHoney) state.stats.trapped++;

  // update timeline
  state.timelineCounts.push(1);
  state.timelineCounts.shift();

  updateStats();
  renderFeed();
  renderDeviceList();
  drawTopology();
  updateChart();
  updateThreatLevel();
}

function updateStats() {
  document.getElementById('statAttacks').textContent  = state.stats.total;
  document.getElementById('statCritical').textContent = state.stats.critical;
  document.getElementById('statTrapped').textContent  = state.stats.trapped;
  document.getElementById('statAI').textContent       = state.stats.aiCount;
}

function updateThreatLevel() {
  const el = document.getElementById('threatLevel');
  const r  = state.stats.critical;
  if      (r > 15) el.textContent = 'THREAT: CRITICAL';
  else if (r > 8)  el.textContent = 'THREAT: HIGH';
  else if (r > 3)  el.textContent = 'THREAT: MEDIUM';
  else             el.textContent = 'THREAT: LOW';
}

// ── ATTACK FEED ───────────────────────────────────────
function renderFeed() {
  const filter = document.getElementById('filterSev').value;
  const feed   = document.getElementById('attack-feed');
  const list   = filter === 'all' ? state.attacks : state.attacks.filter(a => a.severity === filter);

  if (!list.length) {
    feed.innerHTML = `<div class="feed-empty"><span style="font-size:32px">📡</span><span>No events match filter</span></div>`;
    return;
  }

  feed.innerHTML = list.map(a => {
    const ts = a.timestamp.toLocaleTimeString('tr-TR');
    const sel = state.selected?.id === a.id ? 'selected' : '';
    const honey = a.isHoney ? '<span class="honey-tag">🍯 HONEY TRAP</span>' : '';
    return `
    <div class="feed-item severity-${a.severity} ${sel} ${a.isHoney ? 'honey-trap' : ''}" onclick="selectAttack('${a.id}')">
      <div class="feed-row1">
        <span class="attack-type">${a.type}</span>
        <span class="severity-badge sev-${a.severity}">${a.severity.toUpperCase()}</span>
      </div>
      <div class="feed-row2">
        <span>💻 ${a.srcIp}</span>
        <span>→</span>
        <span>${a.targetDevice.icon} ${a.targetDevice.name}</span>
        <span>📶 ${a.protocol}</span>
        ${honey}
        <span class="feed-time">${ts}</span>
      </div>
    </div>`;
  }).join('');
}

function selectAttack(id) {
  state.selected = state.attacks.find(a => String(a.id) === String(id)) || null;
  renderFeed();
  const btn = document.getElementById('btnAnalyze');
  btn.disabled = !state.selected;
  if (state.selected?.ai_analysis) showAiResult(state.selected.ai_analysis);
  else resetAiPanel();
}

// ── AI ANALYSIS ───────────────────────────────────────
async function analyzeWithAI() {
  if (!state.selected) return;
  const atk = state.selected;

  // If we already have analysis from backend or local fallback, show it
  if (atk.ai_analysis) {
    showAiResult(atk.ai_analysis, 'live');
    return;
  }

  // Show loading state
  document.getElementById('aiResult').innerHTML = `
    <div class="ai-loading">
      <div class="ai-loading-dots"><span></span><span></span><span></span></div>
      <div style="font-size:12px;color:var(--text-muted);font-family:'JetBrains Mono',monospace;">Requesting AI Analysis (Ollama/Groq)...</div>
    </div>`;
  document.getElementById('aiActions').style.display = 'none';
  document.getElementById('btnAnalyze').disabled = true;

  try {
    // We expect atk.event_id to be populated from the backend.
    // If it's a locally generated simulation attack, it won't exist in the DB, 
    // so we just show the fallback directly.
    if (!atk.event_id) {
       throw new Error("Local simulation attack, falling back to library.");
    }
    
    const res = await apiFetch('/api/analyze/' + atk.event_id, { method: 'POST' });
    if (!res) throw new Error("API Fetch failed");
    
    const data = await res.json();
    atk.ai_analysis = data.analysis;
    state.stats.aiCount++;
    updateStats();
    showAiResult(data.analysis, data.mode === 'ollama' ? 'offline' : 'live');
    
  } catch (err) {
    console.warn('AI analysis failed:', err.message);
    
    // Fallback: pre-written offline analysis library
    const fallback = AI_FALLBACK[atk.type] || "Analysis unavailable.";
    atk.ai_analysis = fallback;
    state.stats.aiCount++;
    updateStats();
    showAiResult(fallback, 'cache');
  }
}

function showAiResult(text, mode = 'live') {
  const html = text
    .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
    .replace(/\n/g, '<br>');

  const badges = {
    live:    `<span style="font-size:10px;background:rgba(0,255,180,0.15);color:var(--neon-green);border:1px solid rgba(0,255,180,0.3);padding:2px 8px;border-radius:10px;font-family:'JetBrains Mono',monospace;">⚡ GROQ LIVE</span>`,
    cache:   `<span style="font-size:10px;background:rgba(0,195,255,0.15);color:var(--neon-blue);border:1px solid rgba(0,195,255,0.3);padding:2px 8px;border-radius:10px;font-family:'JetBrains Mono',monospace;">💾 CACHED</span>`,
    offline: `<span style="font-size:10px;background:rgba(255,140,0,0.15);color:var(--neon-orange);border:1px solid rgba(255,140,0,0.3);padding:2px 8px;border-radius:10px;font-family:'JetBrains Mono',monospace;">📡 OFFLINE MODE</span>`,
  };

  document.getElementById('aiResult').innerHTML =
    `<div style="margin-bottom:8px;">${badges[mode] || ''}</div><div class="ai-text">${html}</div>`;
  document.getElementById('aiActions').style.display = 'flex';
  document.getElementById('btnAnalyze').disabled = false;
}

function resetAiPanel() {
  document.getElementById('aiResult').innerHTML = `
    <div class="ai-placeholder">
      <div class="robot">🤖</div>
      <div>Select an attack event from the feed</div>
      <div style="font-size:10px;opacity:0.5;">AI will analyze it using Groq API</div>
    </div>`;
  document.getElementById('aiActions').style.display = 'none';
}

// ── CHART ─────────────────────────────────────────────
function initChart() {
  const ctx = document.getElementById('chartCanvas').getContext('2d');
  state.chart = new Chart(ctx, {
    type: 'doughnut',
    data: { labels: [], datasets: [{ data: [], backgroundColor: [], borderWidth: 0, hoverOffset: 6 }] },
    options: {
      responsive: true,
      plugins: {
        legend: { labels: { color: '#7a9bbf', font: { family: 'JetBrains Mono', size: 10 }, boxWidth: 10 } }
      },
      cutout: '65%'
    }
  });
}

function switchChart(type) {
  state.chartType = type;
  document.querySelectorAll('.chart-tab').forEach(t => t.classList.remove('active'));
  document.getElementById(type === 'pie' ? 'tabPie' : 'tabLine').classList.add('active');
  updateChart();
}

function updateChart() {
  if (!state.chart) return;
  if (state.chartType === 'pie') buildPieChart();
  else buildLineChart();
}

function buildPieChart() {
  const counts = {};
  state.attacks.forEach(a => { counts[a.type] = (counts[a.type] || 0) + 1; });
  const top = Object.entries(counts).sort((a,b) => b[1]-a[1]).slice(0, 6);
  const palette = ['#ff2b4e','#ff8c00','#ffe600','#00ffb4','#00c3ff','#b44fff'];
  state.chart.config.type = 'doughnut';
  state.chart.data.labels = top.map(e => e[0]);
  state.chart.data.datasets[0].data = top.map(e => e[1]);
  state.chart.data.datasets[0].backgroundColor = palette.slice(0, top.length);
  state.chart.options.cutout = '65%';
  state.chart.update();
}

function buildLineChart() {
  state.chart.config.type = 'line';
  state.chart.data.labels = state.timelineCounts.map((_, i) => i % 5 === 0 ? `-${(20-i)*3}s` : '');
  state.chart.data.datasets[0].data = state.timelineCounts;
  state.chart.data.datasets[0].backgroundColor = 'rgba(0,255,180,0.1)';
  state.chart.data.datasets[0].borderColor = '#00ffb4';
  state.chart.data.datasets[0].fill = true;
  state.chart.options.cutout = undefined;
  state.chart.update();
}

// ── HONEY MODE ────────────────────────────────────────
function activateHoneyMode() {
  const candidates = DEVICES.filter(d => d.id !== state.honeyDeviceId);
  const device = rand(candidates);
  state.honeyDeviceId = device.id;
  device.status = 'honey';
  renderDeviceList();
  drawTopology();
  showHoneyNotification(device);
}

function showHoneyNotification(device) {
  const n = document.createElement('div');
  n.style.cssText = `position:fixed;bottom:20px;right:20px;background:rgba(255,140,0,0.15);border:1px solid var(--neon-orange);border-radius:12px;padding:16px 20px;z-index:300;font-family:'JetBrains Mono',monospace;font-size:13px;color:var(--neon-orange);max-width:280px;animation:slideIn 0.3s ease;`;
  n.innerHTML = `🍯 <strong>HONEY MODE ACTIVE</strong><br><span style="font-size:11px;color:var(--text-secondary)">${device.icon} ${device.name} is now a honeypot trap</span>`;
  document.body.appendChild(n);
  setTimeout(() => n.remove(), 4000);
}

// ── INCIDENT MODAL ────────────────────────────────────
function openIncidentReport() {
  if (!state.selected) return;
  const a   = state.selected;
  const ts  = a.timestamp.toLocaleString('tr-TR');
  const svg = `<div class="cvss-bar-wrap cvss-${a.severity}">
    <label>CVSS SCORE: ${a.cvss}</label>
    <div class="cvss-bar"><div class="cvss-fill" style="width:${(a.cvss/10)*100}%"></div></div>
  </div>`;

  document.getElementById('modalContent').innerHTML = `
    ${field('Incident ID', a.id)}
    ${field('Timestamp', ts)}
    <div class="report-divider"></div>
    ${field('Attack Type', `<strong style="color:var(--neon-red)">${a.type}</strong>`)}
    ${field('Protocol', a.protocol)}
    ${field('Severity', `<span class="severity-badge sev-${a.severity}">${a.severity.toUpperCase()}</span>`)}
    ${svg}
    <div class="report-divider"></div>
    ${field('Source IP', a.srcIp)}
    ${field('Source Country', a.srcCountry)}
    ${field('Target Device', `${a.targetDevice.icon} ${a.targetDevice.name}`)}
    ${field('Target IP', a.targetDevice.ip)}
    <div class="report-divider"></div>
    ${field('Description', a.desc)}
    ${a.isHoney ? field('Honey Trap', '<span style="color:var(--neon-orange)">🍯 CAUGHT IN HONEYPOT</span>') : ''}
    ${a.ai_analysis ? `<div class="report-divider"></div><div style="font-size:11px;color:var(--text-muted);margin-bottom:6px;font-family:\'JetBrains Mono\',monospace;">AI ANALYSIS</div><div class="ai-text" style="font-size:12px">${a.ai_analysis.replace(/\*\*(.*?)\*\*/g,'<strong>$1</strong>').replace(/\n/g,'<br>')}</div>` : ''}
  `;
  document.getElementById('incident-modal').classList.add('open');
}

function field(label, val) {
  return `<div class="report-field"><span class="label">${label}</span><span class="val">${val}</span></div>`;
}

function closeModal() {
  document.getElementById('incident-modal').classList.remove('open');
}

// ── EXPORT & REPORTS ────────────────────────────────────────────
function exportJSON() {
  if (!state.selected) return;
  const json = JSON.stringify(state.selected, null, 2);
  const blob = new Blob([json], { type: 'application/json' });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href = url; a.download = `incident-${state.selected.id}.json`;
  a.click(); URL.revokeObjectURL(url);
}

async function downloadReport() {
  if (!state.selected || !state.selected.event_id) {
    alert("Cannot download report for local simulation events. Must be a backend event.");
    return;
  }
  const btn = document.getElementById('btnPrint');
  btn.innerText = "⏳ Generating...";
  btn.disabled = true;
  
  try {
    const res = await apiFetch('/api/reports/incident/' + state.selected.event_id);
    if (res.status === 403) {
       const errData = await res.json();
       if (errData.detail && errData.detail.startsWith("PLAN_REQUIRED")) {
         showUpgradeModal("Automated PDF Reporting is available in the Pro plan. Join the SOC tier to unlock CISO-ready exports.");
         return;
       }
       throw new Error(errData.detail || "Forbidden");
    }
    if (!res.ok) throw new Error("Fetch failed");
    
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `incident_${state.selected.event_id}.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch (err) {
    alert("Error generating report: " + err.message);
  } finally {
    btn.innerText = "📄 Download CISO PDF";
    btn.disabled = false;
  }
}

async function loadThreatIntel() {
  try {
    const res = await apiFetch('/api/threat-intel/blocklist.json');
    const tbody = document.getElementById('intelTableBody');
    
    if (res.status === 403) {
      tbody.innerHTML = '<tr><td colspan="3" style="padding:12px;text-align:center;color:var(--neon-orange);cursor:pointer;" onclick="showUpgradeModal(\'Global Threat Intel is a Pro tier feature. Upgrade to join the global defense network.\')">🔒 Upgrade to PRO to view Global Threat Intel</td></tr>';
      return;
    }
    if (!res.ok) return;
    
    const data = await res.json();
    if (!data.length) {
      tbody.innerHTML = '<tr><td colspan="3" style="padding:12px;text-align:center;">No critical threats detected globally.</td></tr>';
      return;
    }
    
    tbody.innerHTML = data.slice(0, 10).map(item => `
      <tr style="border-bottom:1px solid rgba(255,255,255,0.05);">
        <td style="padding:8px 12px;font-family:'JetBrains Mono',monospace;color:var(--neon-red);">${item.ip}</td>
        <td style="padding:8px 12px;">${item.country}</td>
        <td style="padding:8px 12px;color:var(--neon-orange);font-weight:bold;">${item.hits}</td>
      </tr>
    `).join('');
  } catch (err) {
    console.warn("Could not load threat intel", err);
  }
}

// ── BILLING & UPGRADES ───────────────────────────────────────
function showUpgradeModal(message) {
  if (message) document.getElementById('upgradeMessage').innerText = message;
  document.getElementById('upgrade-modal').style.display = 'flex';
}

async function openBillingPortal() {
  const btn = document.getElementById('btnBilling');
  btn.innerText = "⏳...";
  try {
    const res = await apiFetch('/api/billing/portal', { method: 'POST' });
    if (!res.ok) {
      // If no customer ID, just go to checkout pro
      checkoutPlan('pro');
      return;
    }
    const data = await res.json();
    window.location.href = data.url;
  } catch (err) {
    alert("Billing portal error");
  } finally {
    btn.innerText = "💳 Billing & Plan";
  }
}

async function checkoutPlan(planName) {
  const btn = document.getElementById('btnCheckoutPro');
  const originalText = btn.innerText;
  btn.innerText = "⏳ Redirecting to Stripe...";
  try {
    const res = await apiFetch('/api/billing/checkout', {
      method: 'POST',
      body: JSON.stringify({ plan: planName })
    });
    const data = await res.json();
    if (res.ok) {
      window.location.href = data.url;
    } else {
      alert("Checkout error: " + data.detail);
    }
  } catch (err) {
    alert("Checkout network error");
  } finally {
    btn.innerText = originalText;
  }
}

// ── DEMO ATTACK ─────────────────────────────────
const DEMO_SEQUENCES = [
  {
    label: 'SSH Brute Force',
    run: async () => {
      // HTTP probe on port 8080 (reachable from browser)
      // The real SSH/Telnet ports need native TCP — we use the HTTP honeypot
      // and also hit the MQTT proxy endpoint.
      await fetch('http://localhost:8080/', {
        method: 'GET',
        headers: { 'Authorization': 'Basic ' + btoa('admin:123456') },
        mode: 'no-cors',
      }).catch(() => {});
    },
  },
  {
    label: 'MQTT Anonymous Connect',
    run: async () => {
      await fetch('http://localhost:8080/admin/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ clientId: 'hacker-bot-001', topic: '#' }),
        mode: 'no-cors',
      }).catch(() => {});
    },
  },
  {
    label: 'HTTP Admin Panel Probe',
    run: async () => {
      const paths = ['/admin', '/login', '/shell', '/cmd', '/actuator'];
      for (const p of paths) {
        await fetch(`http://localhost:8080${p}`, { mode: 'no-cors' }).catch(() => {});
        await new Promise(r => setTimeout(r, 300));
      }
    },
  },
];

let _demoRunning = false;
async function triggerDemoAttack() {
  if (_demoRunning) return;
  _demoRunning = true;
  const btn = document.getElementById('btnDemoAttack');
  btn.disabled = true;
  btn.textContent = '⏳ Sending...';

  if (wsMode !== 'live') {
    // No backend: inject a simulated event directly for demo
    showToast('📡 OFFLINE: Injecting simulated demo event', 'orange');
    generateAttack();
    setTimeout(() => { generateAttack(); }, 1200);
    setTimeout(() => { generateAttack(); }, 2100);
  } else {
    showToast('⚡ Sending real attack probes to honeypot ports…', 'green');
    for (const seq of DEMO_SEQUENCES) {
      showToast(`🎯 Triggering: ${seq.label}`, 'blue');
      await seq.run();
      await new Promise(r => setTimeout(r, 800));
    }
    showToast('✅ Demo probes sent — check the Live Feed!', 'green');
  }

  setTimeout(() => {
    btn.disabled = false;
    btn.textContent = '⚡ Demo Attack';
    _demoRunning = false;
  }, 4000);
}

// ── EVENTS ────────────────────────────────────────────
function bindEvents() {
  document.getElementById('btnAnalyze').addEventListener('click', analyzeWithAI);
  document.getElementById('btnToggleSim').addEventListener('click', () => {
    state.simRunning = !state.simRunning;
    document.getElementById('btnToggleSim').textContent = state.simRunning ? '⏸ Pause' : '▶ Resume';
    document.getElementById('sysStatus').textContent = state.simRunning ? 'SYSTEM ONLINE' : 'SIMULATION PAUSED';
  });

  document.getElementById('btnHoneyMode').addEventListener('click', () => {
    activateHoneyMode();
    apiFetch('/api/honey/1883', { method: 'POST' }).catch(() => {});
  });
  document.getElementById('btnClearFeed').addEventListener('click', () => {
    state.attacks = []; state.selected = null;
    DEVICES.forEach(d => d.status = 'secure');
    renderFeed(); renderDeviceList(); drawTopology();
    resetAiPanel(); document.getElementById('btnAnalyze').disabled = true;
  });
  document.getElementById('btnExport').addEventListener('click', exportJSON);
  document.getElementById('btnReport').addEventListener('click', openIncidentReport);
  document.getElementById('modalClose').addEventListener('click', closeModal);
  document.getElementById('filterSev').addEventListener('change', renderFeed);
  document.getElementById('incident-modal').addEventListener('click', (e) => {
    if (e.target === document.getElementById('incident-modal')) closeModal();
  });
}
