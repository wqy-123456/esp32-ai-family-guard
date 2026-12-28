#include "rule_engine.h"
#include "generated_rules.h"
#include <SPIFFS.h>
#include <esp_heap_caps.h>
#include <esp_timer.h>
#include <algorithm>
#include <cstring>
#include <cctype>

RuleEngine gRuleEngine;

const char *RuleEngine::categoryName(RuleCategory c) {
    switch (c) {
        case CAT_SCAM: return "scam";
        case CAT_TV_AD: return "tv_ad";
        case CAT_WEB_AD: return "web_ad";
        case CAT_MALWARE: return "malware";
        case CAT_AI_BLOCK: return "ai_scam";
        case CAT_USER_BLOCK: return "user_block";
        default: return "allow";
    }
}

uint64_t RuleEngine::fnv1a64(const char *s, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint8_t)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static size_t normalizeDomain(const char *in, char *out, size_t cap) {
    size_t n = 0;
    while (*in && n + 1 < cap) {
        char c = *in++;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        out[n++] = (char)tolower((unsigned char)c);
    }
    while (n > 0 && out[n - 1] == '.') --n;
    out[n] = '\0';
    return n;
}

bool RuleEngine::begin() {
    _reloadMtx = xSemaphoreCreateMutex();
    _customMtx = xSemaphoreCreateMutex();

    _customRules = (CustomRuleItem *)heap_caps_calloc(
        MAX_CUSTOM_RULES, sizeof(CustomRuleItem), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!_customRules) {
        _customRules = (CustomRuleItem *)calloc(MAX_CUSTOM_RULES, sizeof(CustomRuleItem));
    }

    loadCustomRulesFromStorage();

    uint32_t t0 = millis();
    if (!buildBankFromBuiltin(_banks[0])) {
        return false;
    }
    _activeSlot = 0;
    _lastSwapMs = millis() - t0;
    _peakBankBytes = _banks[0].totalBytes;
    return true;
}

void RuleEngine::freeBank(RuleBank &bank) {
    if (bank.strArena) {
        heap_caps_free(bank.strArena);
        bank.strArena = nullptr;
    }
    if (bank.entries) {
        heap_caps_free(bank.entries);
        bank.entries = nullptr;
    }
    bank.arenaBytes = 0;
    bank.count = 0;
    bank.totalBytes = 0;
    memset(bank.catCounts, 0, sizeof(bank.catCounts));
}

bool RuleEngine::buildBankFromBuiltin(RuleBank &bank) {
    freeBank(bank);

    const uint32_t count = BUILTIN_RULE_COUNT;
    const size_t arenaSize = BUILTIN_STR_BYTES + 64;
    const size_t entryBytes = (size_t)count * sizeof(RuleEntry);

    bank.strArena = (char *)heap_caps_malloc(arenaSize, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    bank.entries = (RuleEntry *)heap_caps_malloc(entryBytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!bank.strArena || !bank.entries) {
        freeBank(bank);
        return false;
    }

    // Lower builder task priority while decoding & sorting in PSRAM so Wi-Fi/lwIP (Core 0)
    // and dnsTask (Core 1) always preempt immediately with zero UDP packet loss.
    UBaseType_t origPrio = uxTaskPriorityGet(nullptr);
    if (origPrio > 1) vTaskPrioritySet(nullptr, 1);

    size_t pos = 0;
    size_t arenaPos = 0;
    char prev[128] = {0};
    char cur[128] = {0};
    uint32_t idx = 0;

    while (pos + 3 <= BUILTIN_RULES_DELTA_LEN && idx < count) {
        uint8_t plen = pgm_read_byte(BUILTIN_RULES_DELTA + pos);
        uint8_t slen = pgm_read_byte(BUILTIN_RULES_DELTA + pos + 1);
        uint8_t cat  = pgm_read_byte(BUILTIN_RULES_DELTA + pos + 2);
        pos += 3;
        if (pos + slen > BUILTIN_RULES_DELTA_LEN) break;
        if ((size_t)plen + slen >= sizeof(cur)) {
            pos += slen;
            continue;
        }
        if (plen > 0) memcpy(cur, prev, plen);
        memcpy_P(cur + plen, BUILTIN_RULES_DELTA + pos, slen);
        pos += slen;
        size_t totalLen = (size_t)plen + slen;
        cur[totalLen] = '\0';

        if (arenaPos + totalLen + 1 > arenaSize) break;
        memcpy(bank.strArena + arenaPos, cur, totalLen + 1);

        bank.entries[idx].hash64 = fnv1a64(cur, totalLen);
        bank.entries[idx].offsetAndCat = ((uint32_t)cat << 24) | ((uint32_t)arenaPos & 0x00FFFFFFU);

        if (cat < 5) bank.catCounts[cat]++;
        arenaPos += totalLen + 1;
        memcpy(prev, cur, totalLen + 1);
        idx++;
        if ((idx & 0x3FFF) == 0) vTaskDelay(1); // yield to keep DNS/WiFi responsive
    }

    bank.count = idx;
    bank.arenaBytes = arenaPos;
    bank.totalBytes = arenaSize + entryBytes;

    // Sort entries by hash64 for O(log N) binary search
    std::sort(bank.entries, bank.entries + bank.count,
              [](const RuleEntry &a, const RuleEntry &b) {
                  return a.hash64 < b.hash64;
              });

    if (origPrio > 1) vTaskPrioritySet(nullptr, origPrio);
    return true;
}

bool RuleEngine::hotReload() {
    if (xSemaphoreTake(_reloadMtx, pdMS_TO_TICKS(100)) != pdTRUE) {
        return false;
    }
    _reloading = true;
    uint32_t t0 = millis();

    int oldSlot = _activeSlot;
    int newSlot = 1 - oldSlot;

    bool ok = buildBankFromBuiltin(_banks[newSlot]);
    if (ok) {
        size_t bothBytes = _banks[oldSlot].totalBytes + _banks[newSlot].totalBytes;
        if (bothBytes > _peakBankBytes) _peakBankBytes = bothBytes;

        // Atomic RCU pointer flip
        portENTER_CRITICAL(&_rcuMux);
        _activeSlot = newSlot;
        portEXIT_CRITICAL(&_rcuMux);

        // Drain any in-flight readers on oldSlot before freeing
        uint32_t waitStart = millis();
        while (millis() - waitStart < 2000) {
            uint32_t readers = 0;
            portENTER_CRITICAL(&_rcuMux);
            readers = _bankReaders[oldSlot];
            portEXIT_CRITICAL(&_rcuMux);
            if (readers == 0) break;
            vTaskDelay(1);
        }

        freeBank(_banks[oldSlot]);
        _swapCount++;
        _lastSwapMs = millis() - t0;
    }

    _reloading = false;
    xSemaphoreGive(_reloadMtx);
    return ok;
}

RuleCategory RuleEngine::searchBankExact(const RuleBank &bank, const char *dom, size_t len) {
    if (!bank.entries || bank.count == 0) return CAT_NONE;
    uint64_t h = fnv1a64(dom, len);

    uint32_t lo = 0, hi = bank.count;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        if (bank.entries[mid].hash64 < h) lo = mid + 1;
        else hi = mid;
    }

    while (lo < bank.count && bank.entries[lo].hash64 == h) {
        uint32_t meta = bank.entries[lo].offsetAndCat;
        uint32_t off = meta & 0x00FFFFFFU;
        uint8_t cat = (uint8_t)(meta >> 24);
        if (strcmp(bank.strArena + off, dom) == 0) {
            return (RuleCategory)cat;
        }
        lo++;
    }
    return CAT_NONE;
}

RuleMatch RuleEngine::match(const char *domain, uint8_t enabledMask) {
    RuleMatch res;
    if (!domain || !domain[0]) return res;

    int64_t t0 = esp_timer_get_time();
    char norm[128];
    size_t normLen = normalizeDomain(domain, norm, sizeof(norm));
    if (normLen == 0) return res;

    // 1. Check custom whitelist & dynamic blocklist (suffix match)
    if (xSemaphoreTake(_customMtx, pdMS_TO_TICKS(50)) == pdTRUE) {
        const char *p = norm;
        while (p && *p) {
            for (size_t i = 0; i < MAX_CUSTOM_RULES; ++i) {
                if (!_customRules[i].active) continue;
                if (strcmp(_customRules[i].domain, p) == 0) {
                    if (_customRules[i].category == 0) {
                        res.whitelisted = true;
                        res.blocked = false;
                        strncpy(res.matchedRule, p, sizeof(res.matchedRule) - 1);
                        xSemaphoreGive(_customMtx);
                        res.lookupUs = (uint32_t)(esp_timer_get_time() - t0);
                        return res;
                    } else {
                        res.blocked = true;
                        res.category = (RuleCategory)_customRules[i].category;
                        strncpy(res.matchedRule, p, sizeof(res.matchedRule) - 1);
                        xSemaphoreGive(_customMtx);
                        res.lookupUs = (uint32_t)(esp_timer_get_time() - t0);
                        return res;
                    }
                }
            }
            const char *dot = strchr(p, '.');
            p = dot ? dot + 1 : nullptr;
            if (p && !strchr(p, '.')) break; // don't match bare TLD
        }
        xSemaphoreGive(_customMtx);
    }

    // 2. Epoch-RCU protected lookup in active PSRAM RuleBank
    portENTER_CRITICAL(&_rcuMux);
    int slot = _activeSlot;
    _bankReaders[slot]++;
    portEXIT_CRITICAL(&_rcuMux);

    const RuleBank &bank = _banks[slot];
    const char *p = norm;
    size_t remLen = normLen;
    while (p && *p) {
        RuleCategory cat = searchBankExact(bank, p, remLen);
        if (cat != CAT_NONE) {
            bool enabled = (enabledMask & (1U << (uint8_t)cat)) != 0;
            if (enabled) {
                res.blocked = true;
                res.category = cat;
                strncpy(res.matchedRule, p, sizeof(res.matchedRule) - 1);
            }
            break;
        }
        const char *dot = strchr(p, '.');
        if (!dot) break;
        p = dot + 1;
        if (!strchr(p, '.')) break; // stop before bare TLD
        remLen = normLen - (size_t)(p - norm);
    }

    portENTER_CRITICAL(&_rcuMux);
    _bankReaders[slot]--;
    uint32_t dt = (uint32_t)(esp_timer_get_time() - t0);
    _totalLookups++;
    _totalLookupUs += dt;
    if (dt > _maxLookupUs) _maxLookupUs = dt;
    portEXIT_CRITICAL(&_rcuMux);

    res.lookupUs = dt;
    return res;
}

bool RuleEngine::addCustomRule(const char *domain, uint8_t category) {
    char norm[96];
    if (normalizeDomain(domain, norm, sizeof(norm)) == 0) return false;

    xSemaphoreTake(_customMtx, portMAX_DELAY);
    int freeIdx = -1;
    for (size_t i = 0; i < MAX_CUSTOM_RULES; ++i) {
        if (_customRules[i].active && strcmp(_customRules[i].domain, norm) == 0) {
            _customRules[i].category = category;
            xSemaphoreGive(_customMtx);
            saveCustomRulesToStorage();
            return true;
        }
        if (!_customRules[i].active && freeIdx < 0) freeIdx = (int)i;
    }
    if (freeIdx < 0) freeIdx = 0; // overwrite oldest slot if full
    strncpy(_customRules[freeIdx].domain, norm, sizeof(_customRules[freeIdx].domain) - 1);
    _customRules[freeIdx].domain[sizeof(_customRules[freeIdx].domain) - 1] = '\0';
    _customRules[freeIdx].category = category;
    _customRules[freeIdx].active = true;
    xSemaphoreGive(_customMtx);

    saveCustomRulesToStorage();
    return true;
}

bool RuleEngine::removeCustomRule(const char *domain) {
    char norm[96];
    if (normalizeDomain(domain, norm, sizeof(norm)) == 0) return false;

    bool removed = false;
    xSemaphoreTake(_customMtx, portMAX_DELAY);
    for (size_t i = 0; i < MAX_CUSTOM_RULES; ++i) {
        if (_customRules[i].active && strcmp(_customRules[i].domain, norm) == 0) {
            _customRules[i].active = false;
            removed = true;
        }
    }
    xSemaphoreGive(_customMtx);
    if (removed) saveCustomRulesToStorage();
    return removed;
}

size_t RuleEngine::listCustomRules(CustomRuleItem *out, size_t maxCount) {
    size_t n = 0;
    xSemaphoreTake(_customMtx, portMAX_DELAY);
    for (size_t i = 0; i < MAX_CUSTOM_RULES && n < maxCount; ++i) {
        if (_customRules[i].active) out[n++] = _customRules[i];
    }
    xSemaphoreGive(_customMtx);
    return n;
}

void RuleEngine::loadCustomRulesFromStorage() {
    if (!SPIFFS.exists("/custom_rules.txt")) return;
    File f = SPIFFS.open("/custom_rules.txt", "r");
    if (!f) return;
    size_t idx = 0;
    while (f.available() && idx < MAX_CUSTOM_RULES) {
        String line = f.readStringUntil('\n');
        line.trim();
        int sep = line.indexOf('|');
        if (sep <= 0) continue;
        int cat = line.substring(0, sep).toInt();
        String dom = line.substring(sep + 1);
        char norm[96];
        if (normalizeDomain(dom.c_str(), norm, sizeof(norm)) > 0) {
            strncpy(_customRules[idx].domain, norm, sizeof(_customRules[idx].domain) - 1);
            _customRules[idx].category = (uint8_t)cat;
            _customRules[idx].active = true;
            idx++;
        }
    }
    f.close();
}

void RuleEngine::saveCustomRulesToStorage() {
    File f = SPIFFS.open("/custom_rules.txt", "w");
    if (!f) return;
    xSemaphoreTake(_customMtx, portMAX_DELAY);
    for (size_t i = 0; i < MAX_CUSTOM_RULES; ++i) {
        if (_customRules[i].active) {
            f.printf("%u|%s\n", (unsigned)_customRules[i].category, _customRules[i].domain);
        }
    }
    xSemaphoreGive(_customMtx);
    f.close();
}

RuleStats RuleEngine::getStats() {
    RuleStats s;
    portENTER_CRITICAL(&_rcuMux);
    int slot = _activeSlot;
    _bankReaders[slot]++;
    s.activeBank = (uint32_t)slot;
    s.totalLookups = _totalLookups;
    s.totalLookupUs = _totalLookupUs;
    s.maxLookupUs = _maxLookupUs;
    portEXIT_CRITICAL(&_rcuMux);

    const RuleBank &b = _banks[slot];
    s.totalRules = b.count;
    s.scamRules = b.catCounts[1];
    s.tvAdRules = b.catCounts[2];
    s.webAdRules = b.catCounts[3];
    s.malwareRules = b.catCounts[4];
    s.currentBankBytes = b.totalBytes;

    portENTER_CRITICAL(&_rcuMux);
    _bankReaders[slot]--;
    portEXIT_CRITICAL(&_rcuMux);

    s.swapCount = _swapCount;
    s.lastSwapMs = _lastSwapMs;
    s.peakBankBytes = _peakBankBytes;
    s.reloading = _reloading;

    xSemaphoreTake(_customMtx, portMAX_DELAY);
    for (size_t i = 0; i < MAX_CUSTOM_RULES; ++i) {
        if (!_customRules[i].active) continue;
        if (_customRules[i].category == 0) s.whitelistCount++;
        else s.dynamicBlockCount++;
    }
    xSemaphoreGive(_customMtx);
    return s;
}
