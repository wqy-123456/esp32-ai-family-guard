#include "config.h"
#include "local_seed.h"
#include <Preferences.h>
#include <WiFi.h>
#include <cstring>

ConfigManager gConfig;

static void copyStr(char *dst, size_t cap, const String &src) {
    if (cap == 0) return;
    strncpy(dst, src.c_str(), cap - 1);
    dst[cap - 1] = '\0';
}

static void copyCStr(char *dst, size_t cap, const char *src) {
    if (cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    strncpy(dst, src, cap - 1);
    dst[cap - 1] = '\0';
}

void ConfigManager::begin() {
    _mtx = xSemaphoreCreateMutex();

    memset(&_cfg, 0, sizeof(_cfg));
    uint64_t mac = ESP.getEfuseMac();
    snprintf(_cfg.ap_ssid, sizeof(_cfg.ap_ssid), "AI-Guard-%04X", (uint16_t)(mac & 0xFFFF));
    copyCStr(_cfg.ap_pass, sizeof(_cfg.ap_pass), "12345678");
    copyCStr(_cfg.upstream_dns1, sizeof(_cfg.upstream_dns1), "223.5.5.5");
    copyCStr(_cfg.upstream_dns2, sizeof(_cfg.upstream_dns2), "119.29.29.29");
    copyCStr(_cfg.ai_endpoint, sizeof(_cfg.ai_endpoint), SEED_AI_ENDPOINT);
    copyCStr(_cfg.ai_model, sizeof(_cfg.ai_model), SEED_AI_MODEL);
    copyCStr(_cfg.ai_key, sizeof(_cfg.ai_key), SEED_AI_KEY);
    copyCStr(_cfg.wifi_ssid, sizeof(_cfg.wifi_ssid), SEED_WIFI_SSID);
    copyCStr(_cfg.wifi_pass, sizeof(_cfg.wifi_pass), SEED_WIFI_PASS);
    copyCStr(_cfg.webhook_url, sizeof(_cfg.webhook_url), SEED_WEBHOOK_URL);

    _cfg.enable_scam = true;
    _cfg.enable_tv_ad = true;
    _cfg.enable_web_ad = true;
    _cfg.enable_malware = true;
    _cfg.enable_ai_l2 = true;
    _cfg.enable_alert_push = true;

    Preferences prefs;
    if (prefs.begin("aiguard", true)) {
        String s;
        s = prefs.getString("w_ssid", "");
        if (s.length() > 0) copyStr(_cfg.wifi_ssid, sizeof(_cfg.wifi_ssid), s);
        s = prefs.getString("w_pass", "");
        if (s.length() > 0 || prefs.isKey("w_pass")) copyStr(_cfg.wifi_pass, sizeof(_cfg.wifi_pass), s);

        s = prefs.getString("dns1", "");
        if (s.length() > 0) copyStr(_cfg.upstream_dns1, sizeof(_cfg.upstream_dns1), s);
        s = prefs.getString("dns2", "");
        if (s.length() > 0) copyStr(_cfg.upstream_dns2, sizeof(_cfg.upstream_dns2), s);

        s = prefs.getString("ai_ep", "");
        if (s.length() > 0) copyStr(_cfg.ai_endpoint, sizeof(_cfg.ai_endpoint), s);
        s = prefs.getString("ai_mdl", "");
        if (s.length() > 0) copyStr(_cfg.ai_model, sizeof(_cfg.ai_model), s);
        s = prefs.getString("ai_key", "");
        if (s.length() > 0) copyStr(_cfg.ai_key, sizeof(_cfg.ai_key), s);
        s = prefs.getString("wh_url", "");
        if (s.length() > 0) copyStr(_cfg.webhook_url, sizeof(_cfg.webhook_url), s);

        _cfg.enable_scam = prefs.getBool("e_scam", true);
        _cfg.enable_tv_ad = prefs.getBool("e_tvad", true);
        _cfg.enable_web_ad = prefs.getBool("e_webad", true);
        _cfg.enable_malware = prefs.getBool("e_mal", true);
        _cfg.enable_ai_l2 = prefs.getBool("e_ail2", true);
        _cfg.enable_alert_push = prefs.getBool("e_push", true);
        prefs.end();
    }
}

AppConfig ConfigManager::get() {
    AppConfig copy;
    xSemaphoreTake(_mtx, portMAX_DELAY);
    copy = _cfg;
    xSemaphoreGive(_mtx);
    return copy;
}

void ConfigManager::save(const AppConfig &cfg) {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    _cfg = cfg;
    xSemaphoreGive(_mtx);

    Preferences prefs;
    if (prefs.begin("aiguard", false)) {
        prefs.putString("w_ssid", cfg.wifi_ssid);
        prefs.putString("w_pass", cfg.wifi_pass);
        prefs.putString("dns1", cfg.upstream_dns1);
        prefs.putString("dns2", cfg.upstream_dns2);
        prefs.putString("ai_ep", cfg.ai_endpoint);
        prefs.putString("ai_mdl", cfg.ai_model);
        prefs.putString("ai_key", cfg.ai_key);
        prefs.putString("wh_url", cfg.webhook_url);
        prefs.putBool("e_scam", cfg.enable_scam);
        prefs.putBool("e_tvad", cfg.enable_tv_ad);
        prefs.putBool("e_webad", cfg.enable_web_ad);
        prefs.putBool("e_mal", cfg.enable_malware);
        prefs.putBool("e_ail2", cfg.enable_ai_l2);
        prefs.putBool("e_push", cfg.enable_alert_push);
        prefs.end();
    }
}

bool ConfigManager::setWifi(const char *ssid, const char *pass) {
    AppConfig c = get();
    copyCStr(c.wifi_ssid, sizeof(c.wifi_ssid), ssid);
    copyCStr(c.wifi_pass, sizeof(c.wifi_pass), pass ? pass : "");
    save(c);
    return true;
}

void ConfigManager::toggleBypass(uint32_t durationMs) {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    uint32_t now = millis();
    if (_bypassUntilMs != 0 && (int32_t)(_bypassUntilMs - now) > 0) {
        _bypassUntilMs = 0;
    } else {
        _bypassUntilMs = now + durationMs;
        if (_bypassUntilMs == 0) _bypassUntilMs = 1;
    }
    xSemaphoreGive(_mtx);
}

void ConfigManager::setBypass(bool active, uint32_t durationMs) {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    if (!active) {
        _bypassUntilMs = 0;
    } else {
        _bypassUntilMs = millis() + durationMs;
        if (_bypassUntilMs == 0) _bypassUntilMs = 1;
    }
    xSemaphoreGive(_mtx);
}

bool ConfigManager::isBypassActive() {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    bool active = false;
    if (_bypassUntilMs != 0) {
        if ((int32_t)(_bypassUntilMs - millis()) > 0) {
            active = true;
        } else {
            _bypassUntilMs = 0;
        }
    }
    xSemaphoreGive(_mtx);
    return active;
}

uint32_t ConfigManager::bypassRemainingSec() {
    xSemaphoreTake(_mtx, portMAX_DELAY);
    uint32_t rem = 0;
    if (_bypassUntilMs != 0) {
        int32_t diff = (int32_t)(_bypassUntilMs - millis());
        if (diff > 0) rem = (uint32_t)(diff / 1000);
        else _bypassUntilMs = 0;
    }
    xSemaphoreGive(_mtx);
    return rem;
}
