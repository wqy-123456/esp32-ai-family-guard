#include <Arduino.h>
#include <SPIFFS.h>
#include <WiFi.h>
#include <esp_heap_caps.h>
#include <esp_wifi.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#include "config.h"
#include "rule_engine.h"
#include "state_store.h"
#include "dns_server.h"
#include "ai_analyzer.h"
#include "lan_monitor.h"
#include "web_server.h"
#include "hw_status.h"

static constexpr int BOOT_BTN_PIN = 0;
static constexpr int LED_PIN = 48; // ESP32-S3-DevKitC-1 onboard WS2812 RGB LED

static volatile uint32_t gScamFlashUntilMs = 0;
static volatile bool gAiBusy = false;
static volatile bool gHotSwapping = false;
static volatile bool gWifiReconnectReq = false;
static TaskHandle_t gHwTaskHandle = nullptr;

void hwFlashScamAlert() {
    gScamFlashUntilMs = millis() + 5000UL;
}

void hwSetAiBusy(bool busy) {
    gAiBusy = busy;
}

void hwSetHotSwapping(bool swapping) {
    gHotSwapping = swapping;
}

void requestWifiReconnect() {
    gWifiReconnectReq = true;
}

TaskWatermarks hwGetTaskWatermarks() {
    TaskWatermarks w{};
    if (gDnsServer.taskHandle()) w.dnsStackFreeWords = uxTaskGetStackHighWaterMark(gDnsServer.taskHandle());
    if (gAiAnalyzer.taskHandle()) w.aiStackFreeWords = uxTaskGetStackHighWaterMark(gAiAnalyzer.taskHandle());
    if (gLanMonitor.taskHandle()) w.lanStackFreeWords = uxTaskGetStackHighWaterMark(gLanMonitor.taskHandle());
    if (gHwTaskHandle) w.hwStackFreeWords = uxTaskGetStackHighWaterMark(gHwTaskHandle);
    return w;
}

static void setRgb(uint8_t r, uint8_t g, uint8_t b) {
#ifdef RGB_BUILTIN
    neopixelWrite(RGB_BUILTIN, r, g, b);
#else
    neopixelWrite(LED_PIN, r, g, b);
#endif
}

static void printStatusSummary() {
    AppConfig cfg = gConfig.get();
    RuleStats rs = gRuleEngine.getStats();
    RuntimeCounters cnt = gState.getCounters();
    size_t psTotal = ESP.getPsramSize();
    size_t psFree = ESP.getFreePsram();
    size_t psUsed = psTotal > psFree ? (psTotal - psFree) : 0;

    Serial.println("\n================ AI Family Guard Status ================");
    Serial.printf("AP  : SSID=%s  PASS=%s  IP=%s\n",
                  cfg.ap_ssid, cfg.ap_pass, WiFi.softAPIP().toString().c_str());
    Serial.printf("STA : %s  SSID=%s  IP=%s  RSSI=%d\n",
                  WiFi.status() == WL_CONNECTED ? "CONNECTED" : "DISCONNECTED",
                  cfg.wifi_ssid,
                  WiFi.status() == WL_CONNECTED ? WiFi.localIP().toString().c_str() : "-",
                  WiFi.status() == WL_CONNECTED ? WiFi.RSSI() : 0);
    Serial.printf("PSRAM: used=%u B (%.2f MB) / total=%u B (%.2f MB) | managed=%u B | peakBank=%u B\n",
                  (unsigned)psUsed, psUsed / 1048576.0f,
                  (unsigned)psTotal, psTotal / 1048576.0f,
                  (unsigned)(rs.currentBankBytes + cnt.psramStoreBytes),
                  (unsigned)rs.peakBankBytes);
    Serial.printf("RULES: total=%u (scam=%u tv=%u web=%u mal=%u dyn=%u) bank=%c swaps=%u lastSwap=%ums\n",
                  rs.totalRules, rs.scamRules, rs.tvAdRules, rs.webAdRules, rs.malwareRules,
                  rs.dynamicBlockCount, rs.activeBank == 0 ? 'A' : 'B', rs.swapCount, rs.lastSwapMs);
    Serial.printf("DNS  : total=%llu blocked=%llu (scam=%llu tv=%llu web=%llu mal=%llu ai=%llu) cache=%llu inflight=%u/%u\n",
                  (unsigned long long)cnt.totalQueries,
                  (unsigned long long)cnt.blockedTotal,
                  (unsigned long long)cnt.blockedScam,
                  (unsigned long long)cnt.blockedTvAd,
                  (unsigned long long)cnt.blockedWebAd,
                  (unsigned long long)cnt.blockedMalware,
                  (unsigned long long)cnt.blockedAi,
                  (unsigned long long)cnt.cacheHits,
                  cnt.dnsInflight, cnt.dnsPeakInflight);
    Serial.printf("AI   : model=%s key=%s analyzed=%u blocked=%u errors=%u queue=%u\n",
                  cfg.ai_model, cfg.ai_key[0] ? "SET" : "EMPTY",
                  cnt.aiAnalyzed, cnt.aiBlocked, cnt.aiErrors, gAiAnalyzer.queueDepth());
    Serial.printf("BOOT : bypass=%s (%us left)\n",
                  gConfig.isBypassActive() ? "ON" : "OFF", gConfig.bypassRemainingSec());
    Serial.println("Commands: ? | reload | bypass | wifi <ssid> <pass> | check <domain>");
    Serial.println("========================================================\n");
}

static void connectStaIfConfigured() {
    AppConfig cfg = gConfig.get();
    if (cfg.wifi_ssid[0] == '\0') return;
    Serial.printf("[WIFI] Connecting to STA SSID='%s'...\n", cfg.wifi_ssid);
    WiFi.begin(cfg.wifi_ssid, cfg.wifi_pass);
}

static void handleSerialLine(String line) {
    line.trim();
    if (line.isEmpty()) return;

    if (line == "?" || line.equalsIgnoreCase("status")) {
        printStatusSummary();
    } else if (line.equalsIgnoreCase("reload")) {
        Serial.println("[CLI] Triggering PSRAM A/B dual-buffer hot-reload...");
        hwSetHotSwapping(true);
        bool ok = gRuleEngine.hotReload();
        hwSetHotSwapping(false);
        RuleStats rs = gRuleEngine.getStats();
        Serial.printf("[CLI] Hot-reload %s: activeBank=%c swaps=%u duration=%ums peakBank=%u B\n",
                      ok ? "OK" : "FAIL", rs.activeBank == 0 ? 'A' : 'B',
                      rs.swapCount, rs.lastSwapMs, (unsigned)rs.peakBankBytes);
    } else if (line.equalsIgnoreCase("bypass")) {
        gConfig.toggleBypass(600000);
        Serial.printf("[CLI] Bypass=%s (%us)\n",
                      gConfig.isBypassActive() ? "ON" : "OFF", gConfig.bypassRemainingSec());
    } else if (line.startsWith("wifi ")) {
        String rest = line.substring(5);
        rest.trim();
        int sp = rest.indexOf(' ');
        String ssid = (sp > 0) ? rest.substring(0, sp) : rest;
        String pass = (sp > 0) ? rest.substring(sp + 1) : "";
        ssid.trim();
        pass.trim();
        gConfig.setWifi(ssid.c_str(), pass.c_str());
        requestWifiReconnect();
        Serial.printf("[CLI] Saved Wi-Fi SSID='%s', reconnecting...\n", ssid.c_str());
    } else if (line.startsWith("check ")) {
        String dom = line.substring(6);
        dom.trim();
        AiVerdict v{};
        String err;
        Serial.printf("[CLI] Running Qwen4 sync check for '%s'...\n", dom.c_str());
        if (gAiAnalyzer.analyzeSync(dom.c_str(), v, err)) {
            Serial.printf("[CLI] Verdict: risk=%u cat=%s type=%s autoBlocked=%d advice=%s\n",
                          v.risk, v.category, v.scamType, v.autoBlocked ? 1 : 0, v.advice);
        } else {
            Serial.printf("[CLI] AI check error: %s\n", err.c_str());
        }
    } else {
        Serial.println("[CLI] Unknown command. Use: ? | reload | bypass | wifi <ssid> <pass> | check <domain>");
    }
}

static void hwControlTask(void *) {
    pinMode(BOOT_BTN_PIN, INPUT_PULLUP);
    bool lastPressed = false;
    uint32_t pressStartMs = 0;
    bool longTriggered = false;
    uint32_t lastWifiCheckMs = 0;
    String serialBuf;

    for (;;) {
        uint32_t now = millis();

        // 1. Physical BOOT button handling (short press = 10-min bypass, long press >=2s = A/B hot-swap)
        bool pressed = (digitalRead(BOOT_BTN_PIN) == LOW);
        if (pressed && !lastPressed) {
            pressStartMs = now;
            longTriggered = false;
        } else if (pressed && lastPressed) {
            if (!longTriggered && (now - pressStartMs >= 2000UL)) {
                longTriggered = true;
                Serial.println("[BOOT] Long press detected -> triggering PSRAM A/B dual-buffer hot-reload!");
                hwSetHotSwapping(true);
                gRuleEngine.hotReload();
                hwSetHotSwapping(false);
            }
        } else if (!pressed && lastPressed) {
            uint32_t held = now - pressStartMs;
            if (!longTriggered && held >= 60UL && held < 2000UL) {
                gConfig.toggleBypass(600000UL);
                bool active = gConfig.isBypassActive();
                Serial.printf("[BOOT] Short press -> 10-min emergency bypass %s\n", active ? "ENABLED" : "DISABLED");
                gState.addAlert("info",
                                active ? "实体按键已开启 10 分钟临时放行" : "实体按键已恢复全自动拦截",
                                active ? "BOOT 键短按触发防误拦临时放行模式，10 分钟后自动恢复守护" : "已提前结束临时放行，恢复反诈与广告拦截",
                                "BOOT", false);
            }
        }
        lastPressed = pressed;

        // 2. RGB LED status indicator (low brightness to avoid glare)
        uint32_t phase = (now / 50UL) % 40UL;
        if (gScamFlashUntilMs != 0 && (int32_t)(gScamFlashUntilMs - now) > 0) {
            bool on = ((now / 120UL) % 2UL) == 0;
            setRgb(on ? 45 : 0, 0, 0); // Rapid red flash on scam intercept
        } else if (gHotSwapping) {
            bool on = ((now / 150UL) % 2UL) == 0;
            setRgb(on ? 28 : 6, 0, on ? 36 : 8); // Purple during A/B swap
        } else if (gAiBusy) {
            bool on = ((now / 180UL) % 2UL) == 0;
            setRgb(0, on ? 10 : 2, on ? 40 : 8); // Blue during Qwen4 inference
        } else if (gConfig.isBypassActive()) {
            setRgb(28, 16, 0); // Steady amber during temporary bypass
        } else if (WiFi.status() == WL_CONNECTED) {
            uint8_t br = (phase < 20) ? (uint8_t)(4 + phase) : (uint8_t)(44 - phase);
            setRgb(0, br, 4); // Gentle emerald pulse = online full AI guard
        } else {
            uint8_t br = (phase < 20) ? (uint8_t)(4 + phase) : (uint8_t)(44 - phase);
            setRgb(0, br / 2, br); // Gentle cyan pulse = AP-only local guard
        }

        // 3. Wi-Fi reconnect handler
        if (gWifiReconnectReq) {
            gWifiReconnectReq = false;
            WiFi.disconnect(false);
            vTaskDelay(pdMS_TO_TICKS(200));
            connectStaIfConfigured();
            lastWifiCheckMs = now;
        } else if (now - lastWifiCheckMs >= 15000UL) {
            lastWifiCheckMs = now;
            AppConfig cfg = gConfig.get();
            if (cfg.wifi_ssid[0] != '\0' && WiFi.status() != WL_CONNECTED) {
                connectStaIfConfigured();
            }
        }

        // 4. Non-blocking Serial CLI
        while (Serial.available() > 0) {
            char c = (char)Serial.read();
            if (c == '\r') continue;
            if (c == '\n') {
                handleSerialLine(serialBuf);
                serialBuf = "";
            } else if (serialBuf.length() < 160) {
                serialBuf += c;
            }
        }

        vTaskDelay(pdMS_TO_TICKS(40));
    }
}

void setup() {
    Serial.begin(115200);
    delay(400);
    Serial.println("\n[BOOT] Starting AI Family Anti-Scam & Ad-Block DNS Guard (ESP32-S3 N16R8)...");

    Serial.println("[BOOT] 1/5 Mounting SPIFFS...");
    if (!SPIFFS.begin(true)) {
        Serial.println("[FS] SPIFFS mount failed");
    }

    Serial.println("[BOOT] 2/5 Loading NVS config...");
    gConfig.begin();
    AppConfig cfg = gConfig.get();

    Serial.println("[BOOT] 3/5 Allocating StateStore rings in PSRAM...");
    if (!gState.begin()) {
        Serial.println("[STORE] StateStore PSRAM init failed!");
    }

    Serial.println("[BOOT] 4/5 Loading 84k+ domain rules into PSRAM Bank A...");
    if (!gRuleEngine.begin()) {
        Serial.println("[RULE] RuleEngine PSRAM init failed!");
    }

    Serial.println("[BOOT] 5/5 Starting Wi-Fi AP+STA & dual-core FreeRTOS tasks...");

    WiFi.mode(WIFI_AP_STA);
    WiFi.setSleep(false); // Low-latency DNS & HTTP responses
    WiFi.softAP(cfg.ap_ssid, cfg.ap_pass);
    Serial.printf("[WIFI] SoftAP ready: SSID=%s PASS=%s IP=%s\n",
                  cfg.ap_ssid, cfg.ap_pass, WiFi.softAPIP().toString().c_str());

    connectStaIfConfigured();

    // Launch dual-core FreeRTOS tasks
    gDnsServer.begin();   // Core 1: Concurrent UDP DNS Guard (32-slot pool)
    gLanMonitor.begin();  // Core 1: LAN anti-leech & device activity monitor
    gAiAnalyzer.begin();  // Core 0: Async Qwen4 semantic scam analyzer & webhook dispatcher
    gWebServer.begin();   // Core 0: Host-aware HTTP dashboard & big-font anti-scam warning page

    xTaskCreatePinnedToCore(hwControlTask, "hwTask", 10240, nullptr, 2, &gHwTaskHandle, 0);

    printStatusSummary();
}

void loop() {
    vTaskDelay(pdMS_TO_TICKS(1000));
}
