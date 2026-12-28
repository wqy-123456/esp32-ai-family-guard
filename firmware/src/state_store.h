#pragma once
#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <stdint.h>
#include "rule_engine.h"

enum QueryAction : uint8_t {
    ACT_ALLOW = 0,
    ACT_CACHE = 1,
    ACT_BLOCK_L1 = 2,
    ACT_BLOCK_AI = 3,
    ACT_BYPASS = 4,
};

struct QueryLogEntry {
    uint32_t seq;
    uint32_t uptimeSec;
    uint32_t clientIp;
    char domain[96];
    uint16_t qtype;
    QueryAction action;
    RuleCategory category;
    uint16_t latencyUs;
    int8_t aiRisk; // -1 if not evaluated
};

struct AiVerdict {
    bool valid;
    uint32_t uptimeSec;
    char domain[96];
    uint8_t risk; // 0..100
    char category[20];
    char scamType[48];
    char advice[192];
    bool autoBlocked;
    bool pushed;
};

struct DnsCacheEntry {
    bool valid;
    uint64_t keyHash;
    char domain[96];
    uint16_t qtype;
    uint32_t expireMs;
    uint16_t respLen;
    uint8_t resp[256];
};

struct LanDevice {
    bool active;
    uint32_t ip;
    uint8_t mac[6];
    bool hasMac;
    bool trusted;
    bool alertedUntrusted;
    char name[40];
    uint32_t firstSeenSec;
    uint32_t lastSeenSec;
    uint32_t queryCount;
    uint32_t blockedCount;
    uint32_t scamHits;
};

struct AlertItem {
    uint32_t id;
    uint32_t uptimeSec;
    char level[12]; // "high", "warn", "info"
    char title[64];
    char detail[224];
    char domain[96];
    bool webhookSent;
};

struct RuntimeCounters {
    uint64_t totalQueries = 0;
    uint64_t cacheHits = 0;
    uint64_t blockedTotal = 0;
    uint64_t blockedScam = 0;
    uint64_t blockedTvAd = 0;
    uint64_t blockedWebAd = 0;
    uint64_t blockedMalware = 0;
    uint64_t blockedAi = 0;
    uint64_t bypassedQueries = 0;

    uint32_t aiAnalyzed = 0;
    uint32_t aiBlocked = 0;
    uint32_t aiErrors = 0;
    uint32_t aiQueueDropped = 0;

    uint32_t dnsInflight = 0;
    uint32_t dnsPeakInflight = 0;
    uint32_t dnsTimeouts = 0;

    size_t psramStoreBytes = 0;
};

class StateStore {
public:
    static constexpr size_t QUERY_RING_CAP = 2048;
    static constexpr size_t AI_CACHE_CAP = 512;
    static constexpr size_t DNS_CACHE_CAP = 512;
    static constexpr size_t LAN_DEV_CAP = 64;
    static constexpr size_t ALERT_CAP = 64;

    bool begin();

    // Query log
    void recordQuery(uint32_t clientIp, const char *domain, uint16_t qtype,
                     QueryAction act, RuleCategory cat, uint16_t latencyUs, int8_t aiRisk = -1);
    size_t getRecentQueries(QueryLogEntry *out, size_t maxCount);

    // DNS cache
    bool lookupDnsCache(const char *domain, uint16_t qtype, uint8_t *outResp, uint16_t *outLen, uint16_t maxLen);
    void putDnsCache(const char *domain, uint16_t qtype, const uint8_t *resp, uint16_t respLen, uint32_t ttlSec);

    // AI verdicts
    bool getAiVerdict(const char *domain, AiVerdict &out);
    void putAiVerdict(const AiVerdict &v);
    size_t getRecentVerdicts(AiVerdict *out, size_t maxCount);

    // LAN devices
    void touchDeviceByIp(uint32_t ip, bool blocked, bool isScam);
    bool touchDeviceMac(uint32_t ip, const uint8_t mac[6], bool &outIsNewUntrusted);
    bool updateDevice(uint32_t ip, const char *name, bool trusted);
    size_t getDevices(LanDevice *out, size_t maxCount);

    // Alerts
    uint32_t addAlert(const char *level, const char *title, const char *detail, const char *domain, bool webhookSent);
    void markAlertWebhookSent(uint32_t id);
    size_t getRecentAlerts(AlertItem *out, size_t maxCount);

    // Counters
    RuntimeCounters getCounters();
    void updateDnsInflight(uint32_t inflight);
    void incDnsTimeout();
    void incAiStats(bool ok, bool blocked);
    void incAiDropped();

    static String ipToStr(uint32_t ip);
    static String macToStr(const uint8_t mac[6]);

private:
    void loadDevicesFromStorage();
    void saveDevicesToStorage();
    void loadAiVerdictsFromStorage();
    void saveAiVerdictsToStorage();

    SemaphoreHandle_t _mtx = nullptr;
    QueryLogEntry *_queryRing = nullptr;
    uint32_t _queryHead = 0;
    uint32_t _querySeq = 0;

    AiVerdict *_aiCache = nullptr;
    uint32_t _aiHead = 0;

    DnsCacheEntry *_dnsCache = nullptr;
    uint32_t _dnsCacheHead = 0;

    LanDevice *_devices = nullptr;

    AlertItem *_alerts = nullptr;
    uint32_t _alertHead = 0;
    uint32_t _alertSeq = 0;

    RuntimeCounters _cnt;
};

extern StateStore gState;
