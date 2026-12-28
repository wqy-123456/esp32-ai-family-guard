#pragma once
#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <stdint.h>
#include <stddef.h>

enum RuleCategory : uint8_t {
    CAT_NONE = 0,
    CAT_SCAM = 1,
    CAT_TV_AD = 2,
    CAT_WEB_AD = 3,
    CAT_MALWARE = 4,
    CAT_AI_BLOCK = 5,
    CAT_USER_BLOCK = 6,
};

struct RuleMatch {
    bool blocked = false;
    bool whitelisted = false;
    RuleCategory category = CAT_NONE;
    char matchedRule[96] = {0};
    uint32_t lookupUs = 0;
};

struct RuleStats {
    uint32_t totalRules = 0;
    uint32_t scamRules = 0;
    uint32_t tvAdRules = 0;
    uint32_t webAdRules = 0;
    uint32_t malwareRules = 0;
    uint32_t dynamicBlockCount = 0;
    uint32_t whitelistCount = 0;

    uint32_t activeBank = 0;       // 0 = A, 1 = B
    uint32_t swapCount = 0;
    uint32_t lastSwapMs = 0;
    size_t currentBankBytes = 0;
    size_t peakBankBytes = 0;

    uint64_t totalLookups = 0;
    uint64_t totalLookupUs = 0;
    uint32_t maxLookupUs = 0;
    bool reloading = false;
};

struct CustomRuleItem {
    char domain[96];
    uint8_t category; // 0 = whitelist, 1..6 = block category
    bool active;
};

class RuleEngine {
public:
    bool begin();
    bool hotReload(); // A/B dual-buffer atomic hot-swap in PSRAM

    RuleMatch match(const char *domain, uint8_t enabledMask);
    bool addCustomRule(const char *domain, uint8_t category); // 0 = whitelist, else block
    bool removeCustomRule(const char *domain);
    size_t listCustomRules(CustomRuleItem *out, size_t maxCount);

    RuleStats getStats();
    static const char *categoryName(RuleCategory c);
    static uint64_t fnv1a64(const char *s, size_t len);

private:
    struct __attribute__((packed)) RuleEntry {
        uint64_t hash64;
        uint32_t offsetAndCat; // low 24-bit string offset, high 8-bit category
    };

    struct RuleBank {
        char *strArena = nullptr;
        size_t arenaBytes = 0;
        RuleEntry *entries = nullptr;
        uint32_t count = 0;
        uint32_t catCounts[5] = {0};
        size_t totalBytes = 0;
    };

    bool buildBankFromBuiltin(RuleBank &bank);
    void freeBank(RuleBank &bank);
    RuleCategory searchBankExact(const RuleBank &bank, const char *dom, size_t len);
    void loadCustomRulesFromStorage();
    void saveCustomRulesToStorage();

    RuleBank _banks[2];
    volatile int _activeSlot = 0;
    volatile uint32_t _bankReaders[2] = {0, 0};
    portMUX_TYPE _rcuMux = portMUX_INITIALIZER_UNLOCKED;

    SemaphoreHandle_t _reloadMtx = nullptr;
    SemaphoreHandle_t _customMtx = nullptr;

    static constexpr size_t MAX_CUSTOM_RULES = 1024;
    CustomRuleItem *_customRules = nullptr; // allocated in PSRAM
    size_t _customCount = 0;

    volatile uint32_t _swapCount = 0;
    volatile uint32_t _lastSwapMs = 0;
    volatile size_t _peakBankBytes = 0;
    volatile bool _reloading = false;

    uint64_t _totalLookups = 0;
    uint64_t _totalLookupUs = 0;
    uint32_t _maxLookupUs = 0;
};

extern RuleEngine gRuleEngine;
