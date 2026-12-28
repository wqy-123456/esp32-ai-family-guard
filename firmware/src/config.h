#pragma once
#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>

struct AppConfig {
    char wifi_ssid[64];
    char wifi_pass[64];
    char ap_ssid[32];
    char ap_pass[32];
    char upstream_dns1[32];
    char upstream_dns2[32];
    char ai_endpoint[160];
    char ai_model[64];
    char ai_key[192];
    char webhook_url[256];

    bool enable_scam;
    bool enable_tv_ad;
    bool enable_web_ad;
    bool enable_malware;
    bool enable_ai_l2;
    bool enable_alert_push;
};

class ConfigManager {
public:
    void begin();
    AppConfig get();
    void save(const AppConfig &cfg);
    bool setWifi(const char *ssid, const char *pass);

    // 10-minute physical BOOT button or dashboard temporary bypass
    void toggleBypass(uint32_t durationMs = 600000);
    void setBypass(bool active, uint32_t durationMs = 600000);
    bool isBypassActive();
    uint32_t bypassRemainingSec();

private:
    SemaphoreHandle_t _mtx = nullptr;
    AppConfig _cfg = {};
    uint32_t _bypassUntilMs = 0;
};

extern ConfigManager gConfig;
