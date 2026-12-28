#include "state_store.h"
#include <SPIFFS.h>
#include <esp_heap_caps.h>
#include <cstring>

StateStore gState;

static void *allocPsramZero(size_t bytes) {
    void *p = heap_caps_calloc(1, bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!p) p = calloc(1, bytes);
    return p;
}

bool StateStore::begin() {
    _mtx = xSemaphoreCreateMutex();

    size_t qBytes = QUERY_RING_CAP * sizeof(QueryLogEntry);
    size_t aBytes = AI_CACHE_CAP * sizeof(AiVerdict);
    size_t dBytes = DNS_CACHE_CAP * sizeof(DnsCacheEntry);
    size_t lBytes = LAN_DEV_CAP * sizeof(LanDevice);
    size_t alBytes = ALERT_CAP * sizeof(AlertItem);

    _queryRing = (QueryLogEntry *)allocPsramZero(qBytes);
    _aiCache   = (AiVerdict *)allocPsramZero(aBytes);
    _dnsCache  = (DnsCacheEntry *)allocPsramZero(dBytes);
    _devices   = (LanDevice *)allocPsramZero(lBytes);
    _alerts    = (AlertItem *)allocPsramZero(alBytes);

    if (!_queryRing || !_aiCache || !_dnsCache || !_devices || !_alerts) {
        return false;
    }

    _cnt.psramStoreBytes = qBytes + aBytes + dBytes + lBytes + alBytes;
    loadDevicesFromStorage();
    loadAiVerdictsFromStorage();
    return true;
}

String StateStore::ipToStr(uint32_t ip) {
    char buf[20];
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
             (unsigned)(ip & 0xFF),
             (unsigned)((ip >> 8) & 0xFF),
             (unsigned)((ip >> 16) & 0xFF),
             (unsigned)((ip >> 24) & 0xFF));
    return String(buf);
}

String StateStore::macToStr(const uint8_t mac[6]) {
    char buf[20];
    snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return String(buf);
}

void StateStore::recordQuery(uint32_t clientIp, const char *domain, uint16_t qtype,
                             QueryAction act, RuleCategory cat, uint16_t latencyUs, int8_t aiRisk) {
    xSemaphoreTake(_mtx, portMAX_DELAY);

    _cnt.totalQueries++;
    if (act == ACT_CACHE) _cnt.cacheHits++;
    else if (act == ACT_BYPASS) _cnt.bypassedQueries++;
    else if (act == ACT_BLOCK_L1 || act == ACT_BLOCK_AI) {
        _cnt.blockedTotal++;
        if (cat == CAT_SCAM) _cnt.blockedScam++;
        else if (cat == CAT_TV_AD) _cnt.blockedTvAd++;
        else if (cat == CAT_WEB_AD) _cnt.blockedWebAd++;
        else if (cat == CAT_MALWARE) _cnt.blockedMalware++;
        else if (cat == CAT_AI_BLOCK) { _cnt.blockedAi++; _cnt.blockedScam++; }
    }

    QueryLogEntry &e = _queryRing[_queryHead];
    e.seq = ++_querySeq;
    e.uptimeSec = millis() / 1000;
    e.clientIp = clientIp;
    strncpy(e.domain, domain ? domain : "", sizeof(e.domain) - 1);
    e.domain[sizeof(e.domain) - 1] = '\0';
    e.qtype = qtype;
    e.action = act;
    e.category = cat;
    e.latencyUs = latencyUs;
    e.aiRisk = aiRisk;
    _queryHead = (_queryHead + 1) % QUERY_RING_CAP;

    xSemaphoreGive(_mtx);

    bool isBlocked = (act == ACT_BLOCK_L1 || act == ACT_BLOCK_AI);
    bool isScam = (cat == CAT_SCAM || cat == CAT_MALWARE || cat == CAT_AI_BLOCK);
    if (clientIp != 0) {
        touchDeviceByIp(clientIp, isBlocked, isScam);
    }
}

size_t StateStore::getRecentQueries(QueryLogEntry *out, size_t maxCount) {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    size_t avail = _querySeq < QUERY_RING_CAP ? _querySeq : QUERY_RING_CAP;
    size_t n = avail < maxCount ? avail : maxCount;
    for (size_t i = 0; i < n; ++i) {
        size_t idx = (_queryHead + QUERY_RING_CAP - 1 - i) % QUERY_RING_CAP;
        out[i] = _queryRing[idx];
    }
    xSemaphoreGive(_mtx);
    return n;
}

bool StateStore::lookupDnsCache(const char *domain, uint16_t qtype, uint8_t *outResp, uint16_t *outLen, uint16_t maxLen) {
    uint64_t h = RuleEngine::fnv1a64(domain, strlen(domain)) ^ ((uint64_t)qtype << 48);
    uint32_t now = millis();
    bool hit = false;

    xSemaphoreTake(_mtx, portMAX_DELAY);
    for (size_t i = 0; i < DNS_CACHE_CAP; ++i) {
        DnsCacheEntry &c = _dnsCache[i];
        if (!c.valid || c.keyHash != h || c.qtype != qtype) continue;
        if ((int32_t)(c.expireMs - now) <= 0) {
            c.valid = false;
            continue;
        }
        if (strcmp(c.domain, domain) == 0 && c.respLen <= maxLen) {
            memcpy(outResp, c.resp, c.respLen);
            *outLen = c.respLen;
            hit = true;
            break;
        }
    }
    xSemaphoreGive(_mtx);
    return hit;
}

void StateStore::putDnsCache(const char *domain, uint16_t qtype, const uint8_t *resp, uint16_t respLen, uint32_t ttlSec) {
    if (!domain || respLen == 0 || respLen > sizeof(DnsCacheEntry::resp)) return;
    if (ttlSec < 15) ttlSec = 15;
    if (ttlSec > 600) ttlSec = 600;
    uint64_t h = RuleEngine::fnv1a64(domain, strlen(domain)) ^ ((uint64_t)qtype << 48);

    xSemaphoreTake(_mtx, portMAX_DELAY);
    int slot = -1;
    for (size_t i = 0; i < DNS_CACHE_CAP; ++i) {
        if (_dnsCache[i].valid && _dnsCache[i].keyHash == h && _dnsCache[i].qtype == qtype &&
            strcmp(_dnsCache[i].domain, domain) == 0) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) {
        slot = (int)_dnsCacheHead;
        _dnsCacheHead = (_dnsCacheHead + 1) % DNS_CACHE_CAP;
    }
    DnsCacheEntry &c = _dnsCache[slot];
    c.valid = true;
    c.keyHash = h;
    strncpy(c.domain, domain, sizeof(c.domain) - 1);
    c.domain[sizeof(c.domain) - 1] = '\0';
    c.qtype = qtype;
    c.expireMs = millis() + ttlSec * 1000UL;
    c.respLen = respLen;
    memcpy(c.resp, resp, respLen);
    xSemaphoreGive(_mtx);
}

bool StateStore::getAiVerdict(const char *domain, AiVerdict &out) {
    bool found = false;
    xSemaphoreTake(_mtx, portMAX_DELAY);
    for (size_t i = 0; i < AI_CACHE_CAP; ++i) {
        if (_aiCache[i].valid && strcasecmp(_aiCache[i].domain, domain) == 0) {
            out = _aiCache[i];
            found = true;
            break;
        }
    }
    xSemaphoreGive(_mtx);
    return found;
}

void StateStore::putAiVerdict(const AiVerdict &v) {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    int slot = -1;
    for (size_t i = 0; i < AI_CACHE_CAP; ++i) {
        if (_aiCache[i].valid && strcasecmp(_aiCache[i].domain, v.domain) == 0) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) {
        slot = (int)_aiHead;
        _aiHead = (_aiHead + 1) % AI_CACHE_CAP;
    }
    _aiCache[slot] = v;
    _aiCache[slot].valid = true;
    xSemaphoreGive(_mtx);
    saveAiVerdictsToStorage();
}

size_t StateStore::getRecentVerdicts(AiVerdict *out, size_t maxCount) {
    size_t n = 0;
    xSemaphoreTake(_mtx, portMAX_DELAY);
    for (size_t i = 0; i < AI_CACHE_CAP && n < maxCount; ++i) {
        size_t idx = (_aiHead + AI_CACHE_CAP - 1 - i) % AI_CACHE_CAP;
        if (_aiCache[idx].valid) {
            out[n++] = _aiCache[idx];
        }
    }
    xSemaphoreGive(_mtx);
    return n;
}

void StateStore::touchDeviceByIp(uint32_t ip, bool blocked, bool isScam) {
    uint32_t nowSec = millis() / 1000;
    xSemaphoreTake(_mtx, portMAX_DELAY);
    int slot = -1;
    int freeSlot = -1;
    for (size_t i = 0; i < LAN_DEV_CAP; ++i) {
        if (_devices[i].active && _devices[i].ip == ip) {
            slot = (int)i;
            break;
        }
        if (!_devices[i].active && freeSlot < 0) freeSlot = (int)i;
    }
    if (slot < 0) {
        slot = freeSlot >= 0 ? freeSlot : (int)(LAN_DEV_CAP - 1);
        memset(&_devices[slot], 0, sizeof(LanDevice));
        _devices[slot].active = true;
        _devices[slot].ip = ip;
        _devices[slot].firstSeenSec = nowSec;
        snprintf(_devices[slot].name, sizeof(_devices[slot].name), "设备-%u", (unsigned)((ip >> 24) & 0xFF));
    }
    _devices[slot].lastSeenSec = nowSec;
    _devices[slot].queryCount++;
    if (blocked) _devices[slot].blockedCount++;
    if (isScam) _devices[slot].scamHits++;
    xSemaphoreGive(_mtx);
}

bool StateStore::touchDeviceMac(uint32_t ip, const uint8_t mac[6], bool &outIsNewUntrusted) {
    outIsNewUntrusted = false;
    uint32_t nowSec = millis() / 1000;
    xSemaphoreTake(_mtx, portMAX_DELAY);
    int slot = -1;
    int freeSlot = -1;
    for (size_t i = 0; i < LAN_DEV_CAP; ++i) {
        if (_devices[i].active) {
            if ((_devices[i].hasMac && memcmp(_devices[i].mac, mac, 6) == 0) ||
                (_devices[i].ip == ip && ip != 0)) {
                slot = (int)i;
                break;
            }
        } else if (freeSlot < 0) {
            freeSlot = (int)i;
        }
    }
    if (slot < 0) {
        if (freeSlot < 0) {
            xSemaphoreGive(_mtx);
            return false;
        }
        slot = freeSlot;
        memset(&_devices[slot], 0, sizeof(LanDevice));
        _devices[slot].active = true;
        _devices[slot].firstSeenSec = nowSec;
        snprintf(_devices[slot].name, sizeof(_devices[slot].name), "新设备-%02X%02X", mac[4], mac[5]);
    }
    if (ip != 0) _devices[slot].ip = ip;
    memcpy(_devices[slot].mac, mac, 6);
    _devices[slot].hasMac = true;
    _devices[slot].lastSeenSec = nowSec;

    if (!_devices[slot].trusted && !_devices[slot].alertedUntrusted) {
        _devices[slot].alertedUntrusted = true;
        outIsNewUntrusted = true;
    }
    xSemaphoreGive(_mtx);
    return true;
}

bool StateStore::updateDevice(uint32_t ip, const char *name, bool trusted) {
    bool found = false;
    xSemaphoreTake(_mtx, portMAX_DELAY);
    for (size_t i = 0; i < LAN_DEV_CAP; ++i) {
        if (_devices[i].active && _devices[i].ip == ip) {
            if (name && name[0]) {
                strncpy(_devices[i].name, name, sizeof(_devices[i].name) - 1);
                _devices[i].name[sizeof(_devices[i].name) - 1] = '\0';
            }
            _devices[i].trusted = trusted;
            found = true;
            break;
        }
    }
    xSemaphoreGive(_mtx);
    if (found) saveDevicesToStorage();
    return found;
}

size_t StateStore::getDevices(LanDevice *out, size_t maxCount) {
    size_t n = 0;
    xSemaphoreTake(_mtx, portMAX_DELAY);
    for (size_t i = 0; i < LAN_DEV_CAP && n < maxCount; ++i) {
        if (_devices[i].active) out[n++] = _devices[i];
    }
    xSemaphoreGive(_mtx);
    return n;
}

uint32_t StateStore::addAlert(const char *level, const char *title, const char *detail, const char *domain, bool webhookSent) {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    AlertItem &a = _alerts[_alertHead];
    a.id = ++_alertSeq;
    a.uptimeSec = millis() / 1000;
    strncpy(a.level, level ? level : "info", sizeof(a.level) - 1);
    a.level[sizeof(a.level) - 1] = '\0';
    strncpy(a.title, title ? title : "", sizeof(a.title) - 1);
    a.title[sizeof(a.title) - 1] = '\0';
    strncpy(a.detail, detail ? detail : "", sizeof(a.detail) - 1);
    a.detail[sizeof(a.detail) - 1] = '\0';
    strncpy(a.domain, domain ? domain : "", sizeof(a.domain) - 1);
    a.domain[sizeof(a.domain) - 1] = '\0';
    a.webhookSent = webhookSent;
    _alertHead = (_alertHead + 1) % ALERT_CAP;
    uint32_t id = a.id;
    xSemaphoreGive(_mtx);
    return id;
}

void StateStore::markAlertWebhookSent(uint32_t id) {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    for (size_t i = 0; i < ALERT_CAP; ++i) {
        if (_alerts[i].id == id) {
            _alerts[i].webhookSent = true;
            break;
        }
    }
    xSemaphoreGive(_mtx);
}

size_t StateStore::getRecentAlerts(AlertItem *out, size_t maxCount) {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    size_t avail = _alertSeq < ALERT_CAP ? _alertSeq : ALERT_CAP;
    size_t n = avail < maxCount ? avail : maxCount;
    for (size_t i = 0; i < n; ++i) {
        size_t idx = (_alertHead + ALERT_CAP - 1 - i) % ALERT_CAP;
        out[i] = _alerts[idx];
    }
    xSemaphoreGive(_mtx);
    return n;
}

RuntimeCounters StateStore::getCounters() {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    RuntimeCounters c = _cnt;
    xSemaphoreGive(_mtx);
    return c;
}

void StateStore::updateDnsInflight(uint32_t inflight) {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    _cnt.dnsInflight = inflight;
    if (inflight > _cnt.dnsPeakInflight) _cnt.dnsPeakInflight = inflight;
    xSemaphoreGive(_mtx);
}

void StateStore::incDnsTimeout() {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    _cnt.dnsTimeouts++;
    xSemaphoreGive(_mtx);
}

void StateStore::incAiStats(bool ok, bool blocked) {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    if (ok) {
        _cnt.aiAnalyzed++;
        if (blocked) _cnt.aiBlocked++;
    } else {
        _cnt.aiErrors++;
    }
    xSemaphoreGive(_mtx);
}

void StateStore::incAiDropped() {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    _cnt.aiQueueDropped++;
    xSemaphoreGive(_mtx);
}

void StateStore::loadDevicesFromStorage() {
    if (!SPIFFS.exists("/devices.txt")) return;
    File f = SPIFFS.open("/devices.txt", "r");
    if (!f) return;
    size_t idx = 0;
    while (f.available() && idx < LAN_DEV_CAP) {
        String line = f.readStringUntil('\n');
        line.trim();
        int p1 = line.indexOf('|');
        int p2 = line.indexOf('|', p1 + 1);
        int p3 = line.indexOf('|', p2 + 1);
        if (p1 <= 0 || p2 <= p1 || p3 <= p2) continue;
        uint32_t ip = (uint32_t)strtoul(line.substring(0, p1).c_str(), nullptr, 10);
        String macStr = line.substring(p1 + 1, p2);
        bool trusted = line.substring(p2 + 1, p3).toInt() != 0;
        String name = line.substring(p3 + 1);

        LanDevice &d = _devices[idx++];
        d.active = true;
        d.ip = ip;
        d.trusted = trusted;
        d.alertedUntrusted = trusted;
        strncpy(d.name, name.c_str(), sizeof(d.name) - 1);
        if (macStr.length() == 17) {
            unsigned m[6];
            if (sscanf(macStr.c_str(), "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6) {
                for (int k = 0; k < 6; ++k) d.mac[k] = (uint8_t)m[k];
                d.hasMac = true;
            }
        }
    }
    f.close();
}

void StateStore::saveDevicesToStorage() {
    File f = SPIFFS.open("/devices.txt", "w");
    if (!f) return;
    xSemaphoreTake(_mtx, portMAX_DELAY);
    for (size_t i = 0; i < LAN_DEV_CAP; ++i) {
        if (!_devices[i].active) continue;
        if (!_devices[i].trusted && strncmp(_devices[i].name, "设备-", 7) == 0) continue;
        String ms = _devices[i].hasMac ? macToStr(_devices[i].mac) : "-";
        f.printf("%u|%s|%d|%s\n", (unsigned)_devices[i].ip, ms.c_str(), _devices[i].trusted ? 1 : 0, _devices[i].name);
    }
    xSemaphoreGive(_mtx);
    f.close();
}

static String sanitizeField(const char *s) {
    String out;
    if (!s) return out;
    for (const char *p = s; *p; ++p) {
        if (*p == '\r' || *p == '\n') out += ' ';
        else if (*p == '|') out += '/';
        else out += *p;
    }
    return out;
}

void StateStore::loadAiVerdictsFromStorage() {
    if (!SPIFFS.exists("/ai_verdicts.txt")) return;
    File f = SPIFFS.open("/ai_verdicts.txt", "r");
    if (!f) return;
    while (f.available()) {
        String line = f.readStringUntil('\n');
        line.trim();
        if (line.isEmpty()) continue;
        // Format: domain|risk|autoBlocked|category|scamType|advice
        int p1 = line.indexOf('|');
        int p2 = line.indexOf('|', p1 + 1);
        int p3 = line.indexOf('|', p2 + 1);
        int p4 = line.indexOf('|', p3 + 1);
        int p5 = line.indexOf('|', p4 + 1);
        if (p1 <= 0 || p2 <= p1 || p3 <= p2 || p4 <= p3 || p5 <= p4) continue;

        AiVerdict v{};
        v.valid = true;
        v.uptimeSec = 0;
        strncpy(v.domain, line.substring(0, p1).c_str(), sizeof(v.domain) - 1);
        v.risk = (uint8_t)line.substring(p1 + 1, p2).toInt();
        v.autoBlocked = (line.substring(p2 + 1, p3).toInt() != 0);
        strncpy(v.category, line.substring(p3 + 1, p4).c_str(), sizeof(v.category) - 1);
        strncpy(v.scamType, line.substring(p4 + 1, p5).c_str(), sizeof(v.scamType) - 1);
        strncpy(v.advice, line.substring(p5 + 1).c_str(), sizeof(v.advice) - 1);

        uint32_t slot = _aiHead;
        _aiHead = (_aiHead + 1) % AI_CACHE_CAP;
        _aiCache[slot] = v;
    }
    f.close();
}

void StateStore::saveAiVerdictsToStorage() {
    File f = SPIFFS.open("/ai_verdicts.txt", "w");
    if (!f) return;
    xSemaphoreTake(_mtx, portMAX_DELAY);
    for (size_t i = 0; i < AI_CACHE_CAP; ++i) {
        // Save from oldest to newest so reload preserves order
        size_t idx = (_aiHead + i) % AI_CACHE_CAP;
        const AiVerdict &v = _aiCache[idx];
        if (!v.valid || !v.domain[0]) continue;
        f.printf("%s|%u|%d|%s|%s|%s\n",
                 sanitizeField(v.domain).c_str(),
                 (unsigned)v.risk,
                 v.autoBlocked ? 1 : 0,
                 sanitizeField(v.category).c_str(),
                 sanitizeField(v.scamType).c_str(),
                 sanitizeField(v.advice).c_str());
    }
    xSemaphoreGive(_mtx);
    f.close();
}
