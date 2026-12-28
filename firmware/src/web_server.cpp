#include "web_server.h"
#include "config.h"
#include "rule_engine.h"
#include "state_store.h"
#include "ai_analyzer.h"
#include "hw_status.h"
#include "json_util.h"
#include "generated_web.h"

#include <WiFi.h>
#include <esp_heap_caps.h>
#include <lwip/inet.h>
#include <cstring>
#include <cctype>

GuardWebServer gWebServer;

// Declared in main.cpp to trigger async Wi-Fi reconnect when SSID/pass updated
extern void requestWifiReconnect();

static String getHeaderStr(httpd_req_t *req, const char *name) {
    size_t len = httpd_req_get_hdr_value_len(req, name);
    if (len == 0 || len > 160) return "";
    char buf[164];
    if (httpd_req_get_hdr_value_str(req, name, buf, sizeof(buf)) == ESP_OK) {
        return String(buf);
    }
    return "";
}

static String stripHostPort(const String &host) {
    int colon = host.indexOf(':');
    String h = (colon >= 0) ? host.substring(0, colon) : host;
    h.trim();
    h.toLowerCase();
    return h;
}

static bool isManagementHost(const String &rawHost) {
    String h = stripHostPort(rawHost);
    if (h.isEmpty()) return true;
    if (h == "guard.home" || h == "ai-guard.local" || h == "homeguard.local" || h == "localhost") {
        return true;
    }
    String apIp = WiFi.softAPIP().toString();
    if (h == apIp) return true;
    if (WiFi.status() == WL_CONNECTED) {
        String staIp = WiFi.localIP().toString();
        if (h == staIp) return true;
    }
    return false;
}

static String getBoardIpForDisplay() {
    if (WiFi.status() == WL_CONNECTED) {
        return WiFi.localIP().toString();
    }
    return WiFi.softAPIP().toString();
}

static String readBody(httpd_req_t *req, size_t maxBytes = 2048) {
    size_t total = req->content_len;
    if (total == 0) return "";
    if (total > maxBytes) total = maxBytes;
    String body;
    body.reserve(total + 1);
    char buf[256];
    size_t remain = total;
    while (remain > 0) {
        size_t chunk = remain < sizeof(buf) ? remain : sizeof(buf);
        int r = httpd_req_recv(req, buf, chunk);
        if (r <= 0) {
            if (r == HTTPD_SOCK_ERR_TIMEOUT) continue;
            break;
        }
        body.concat(buf, (unsigned int)r);
        remain -= (size_t)r;
    }
    return body;
}

static String getQueryParam(httpd_req_t *req, const char *key) {
    size_t qlen = httpd_req_get_url_query_len(req);
    if (qlen == 0 || qlen > 256) return "";
    char qbuf[260];
    if (httpd_req_get_url_query_str(req, qbuf, sizeof(qbuf)) != ESP_OK) return "";
    char val[128];
    if (httpd_query_key_value(qbuf, key, val, sizeof(val)) == ESP_OK) {
        // Basic percent decode for domain chars
        String out;
        for (size_t i = 0; val[i]; ++i) {
            if (val[i] == '%' && val[i + 1] && val[i + 2]) {
                int h1 = JsonUtil::hexVal(val[i + 1]);
                int h2 = JsonUtil::hexVal(val[i + 2]);
                if (h1 >= 0 && h2 >= 0) {
                    out += (char)((h1 << 4) | h2);
                    i += 2;
                    continue;
                }
            }
            out += val[i];
        }
        return out;
    }
    return "";
}

static esp_err_t sendJson(httpd_req_t *req, const String &json, const char *status = "200 OK") {
    httpd_resp_set_status(req, status);
    httpd_resp_set_type(req, "application/json; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, json.c_str(), (ssize_t)json.length());
}

static esp_err_t sendGzipHtml(httpd_req_t *req, const uint8_t *data, size_t len) {
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Content-Encoding", "gzip");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, reinterpret_cast<const char *>(data), (ssize_t)len);
}

static const char *categoryZh(RuleCategory c) {
    switch (c) {
        case CAT_SCAM: return "高危诈骗/钓鱼网站";
        case CAT_TV_AD: return "智能电视广告域名";
        case CAT_WEB_AD: return "网页/弹窗广告域名";
        case CAT_MALWARE: return "恶意软件/诱导下载";
        case CAT_AI_BLOCK: return "Qwen4 AI 实时研判高危诈骗";
        case CAT_USER_BLOCK: return "家人手动拉黑网站";
        default: return "疑似风险网站";
    }
}

static const char *actionName(QueryAction a) {
    switch (a) {
        case ACT_CACHE: return "cache";
        case ACT_BLOCK_L1: return "block_l1";
        case ACT_BLOCK_AI: return "block_ai";
        case ACT_BYPASS: return "bypass";
        default: return "allow";
    }
}

static String maskKey(const char *key) {
    size_t n = strlen(key);
    if (n == 0) return "";
    if (n <= 10) return "******";
    String s;
    s.concat(key, 6);
    s += "******";
    s += (key + n - 4);
    return s;
}

// ---------------- Page Handlers ----------------

static esp_err_t handleRoot(httpd_req_t *req) {
    String host = getHeaderStr(req, "Host");
    if (!isManagementHost(host)) {
        return sendGzipHtml(req, WARNING_HTML_GZ, WARNING_HTML_GZ_LEN);
    }
    return sendGzipHtml(req, DASHBOARD_HTML_GZ, DASHBOARD_HTML_GZ_LEN);
}

static esp_err_t handleWarningPage(httpd_req_t *req) {
    return sendGzipHtml(req, WARNING_HTML_GZ, WARNING_HTML_GZ_LEN);
}

// ---------------- API Handlers ----------------

static esp_err_t handleWarnInfo(httpd_req_t *req) {
    String dom = getQueryParam(req, "domain");
    if (dom.isEmpty()) {
        dom = stripHostPort(getHeaderStr(req, "Host"));
    }
    dom.trim();
    dom.toLowerCase();

    RuleMatch m = gRuleEngine.match(dom.c_str(), 0xFF);
    AiVerdict v{};
    bool hasAi = gState.getAiVerdict(dom.c_str(), v);
    if (!hasAi && m.matchedRule[0]) {
        hasAi = gState.getAiVerdict(m.matchedRule, v);
    }

    String j;
    j.reserve(640);
    j += "{\"domain\":\""; j += JsonUtil::escape(dom);
    j += "\",\"blocked\":"; j += (m.blocked ? "true" : "false");
    j += ",\"category\":\""; j += RuleEngine::categoryName(m.category);
    j += "\",\"categoryZh\":\""; j += categoryZh(m.category);
    j += "\",\"matchedRule\":\""; j += JsonUtil::escape(m.matchedRule);
    j += "\",\"hasAi\":"; j += (hasAi ? "true" : "false");
    if (hasAi) {
        j += ",\"risk\":"; j += String(v.risk);
        j += ",\"scamType\":\""; j += JsonUtil::escape(v.scamType);
        j += "\",\"advice\":\""; j += JsonUtil::escape(v.advice); j += "\"";
    } else {
        j += ",\"risk\":90,\"scamType\":\"内置反诈库命中高危域名\",\"advice\":\"请勿在此网页输入银行卡号、身份证号、验证码或下载安装任何App，请先给子女打电话核实！\"";
    }
    j += ",\"boardIp\":\""; j += getBoardIpForDisplay();
    j += "\",\"apIp\":\""; j += WiFi.softAPIP().toString();
    j += "\",\"bypassActive\":"; j += (gConfig.isBypassActive() ? "true" : "false");
    j += ",\"bypassRemainSec\":"; j += String(gConfig.bypassRemainingSec());
    j += "}";
    return sendJson(req, j);
}

static esp_err_t handleStatus(httpd_req_t *req) {
    AppConfig cfg = gConfig.get();
    RuleStats rs = gRuleEngine.getStats();
    RuntimeCounters cnt = gState.getCounters();
    TaskWatermarks tw = hwGetTaskWatermarks();

    size_t psTotal = ESP.getPsramSize();
    size_t psFree = ESP.getFreePsram();
    size_t psUsed = (psTotal > psFree) ? (psTotal - psFree) : 0;
    size_t sramTotal = ESP.getHeapSize();
    size_t sramFree = ESP.getFreeHeap();
    size_t managedTotal = rs.currentBankBytes + cnt.psramStoreBytes;
    size_t managedPeak = rs.peakBankBytes + cnt.psramStoreBytes;
    uint32_t avgLookupUs = rs.totalLookups ? (uint32_t)(rs.totalLookupUs / rs.totalLookups) : 0;

    bool staConn = (WiFi.status() == WL_CONNECTED);

    String j;
    j.reserve(2200);
    j += "{\"device\":{";
    j += "\"apSsid\":\""; j += JsonUtil::escape(cfg.ap_ssid);
    j += "\",\"apPass\":\""; j += JsonUtil::escape(cfg.ap_pass);
    j += "\",\"apIp\":\""; j += WiFi.softAPIP().toString();
    j += "\",\"staConnected\":"; j += (staConn ? "true" : "false");
    j += ",\"staSsid\":\""; j += JsonUtil::escape(staConn ? WiFi.SSID() : String(cfg.wifi_ssid));
    j += "\",\"staIp\":\""; j += (staConn ? WiFi.localIP().toString() : String(""));
    j += "\",\"staRssi\":"; j += String(staConn ? WiFi.RSSI() : 0);
    j += ",\"uptimeSec\":"; j += String(millis() / 1000UL);
    j += ",\"bypassActive\":"; j += (gConfig.isBypassActive() ? "true" : "false");
    j += ",\"bypassRemainSec\":"; j += String(gConfig.bypassRemainingSec());
    j += "},\"memory\":{";
    j += "\"psramTotal\":"; j += String((uint32_t)psTotal);
    j += ",\"psramFree\":"; j += String((uint32_t)psFree);
    j += ",\"psramUsed\":"; j += String((uint32_t)psUsed);
    j += ",\"sramTotal\":"; j += String((uint32_t)sramTotal);
    j += ",\"sramFree\":"; j += String((uint32_t)sramFree);
    j += ",\"engineBankBytes\":"; j += String((uint32_t)rs.currentBankBytes);
    j += ",\"enginePeakBytes\":"; j += String((uint32_t)rs.peakBankBytes);
    j += ",\"storePsramBytes\":"; j += String((uint32_t)cnt.psramStoreBytes);
    j += ",\"managedPsramTotal\":"; j += String((uint32_t)managedTotal);
    j += ",\"managedPsramPeak\":"; j += String((uint32_t)managedPeak);
    j += "},\"rules\":{";
    j += "\"totalRules\":"; j += String(rs.totalRules);
    j += ",\"scamRules\":"; j += String(rs.scamRules);
    j += ",\"tvAdRules\":"; j += String(rs.tvAdRules);
    j += ",\"webAdRules\":"; j += String(rs.webAdRules);
    j += ",\"malwareRules\":"; j += String(rs.malwareRules);
    j += ",\"dynamicBlockCount\":"; j += String(rs.dynamicBlockCount);
    j += ",\"whitelistCount\":"; j += String(rs.whitelistCount);
    j += ",\"activeBank\":"; j += String(rs.activeBank);
    j += ",\"swapCount\":"; j += String(rs.swapCount);
    j += ",\"lastSwapMs\":"; j += String(rs.lastSwapMs);
    j += ",\"avgLookupUs\":"; j += String(avgLookupUs);
    j += ",\"maxLookupUs\":"; j += String(rs.maxLookupUs);
    j += ",\"reloading\":"; j += (rs.reloading ? "true" : "false");
    j += "},\"counters\":{";
    j += "\"totalQueries\":"; j += String((uint32_t)cnt.totalQueries);
    j += ",\"cacheHits\":"; j += String((uint32_t)cnt.cacheHits);
    j += ",\"blockedTotal\":"; j += String((uint32_t)cnt.blockedTotal);
    j += ",\"blockedScam\":"; j += String((uint32_t)cnt.blockedScam);
    j += ",\"blockedTvAd\":"; j += String((uint32_t)cnt.blockedTvAd);
    j += ",\"blockedWebAd\":"; j += String((uint32_t)cnt.blockedWebAd);
    j += ",\"blockedMalware\":"; j += String((uint32_t)cnt.blockedMalware);
    j += ",\"blockedAi\":"; j += String((uint32_t)cnt.blockedAi);
    j += ",\"bypassedQueries\":"; j += String((uint32_t)cnt.bypassedQueries);
    j += ",\"aiAnalyzed\":"; j += String(cnt.aiAnalyzed);
    j += ",\"aiBlocked\":"; j += String(cnt.aiBlocked);
    j += ",\"aiErrors\":"; j += String(cnt.aiErrors);
    j += ",\"aiQueueDepth\":"; j += String(gAiAnalyzer.queueDepth());
    j += ",\"dnsInflight\":"; j += String(cnt.dnsInflight);
    j += ",\"dnsPeakInflight\":"; j += String(cnt.dnsPeakInflight);
    j += ",\"dnsTimeouts\":"; j += String(cnt.dnsTimeouts);
    j += "},\"tasks\":{";
    j += "\"dnsStackFree\":"; j += String(tw.dnsStackFreeWords * 4);
    j += ",\"aiStackFree\":"; j += String(tw.aiStackFreeWords * 4);
    j += ",\"lanStackFree\":"; j += String(tw.lanStackFreeWords * 4);
    j += ",\"hwStackFree\":"; j += String(tw.hwStackFreeWords * 4);
    j += "},\"config\":{";
    j += "\"wifi_ssid\":\""; j += JsonUtil::escape(cfg.wifi_ssid);
    j += "\",\"upstream_dns1\":\""; j += JsonUtil::escape(cfg.upstream_dns1);
    j += "\",\"upstream_dns2\":\""; j += JsonUtil::escape(cfg.upstream_dns2);
    j += "\",\"ai_endpoint\":\""; j += JsonUtil::escape(cfg.ai_endpoint);
    j += "\",\"ai_model\":\""; j += JsonUtil::escape(cfg.ai_model);
    j += "\",\"has_ai_key\":"; j += (cfg.ai_key[0] ? "true" : "false");
    j += ",\"ai_key_masked\":\""; j += JsonUtil::escape(maskKey(cfg.ai_key));
    j += "\",\"webhook_url\":\""; j += JsonUtil::escape(cfg.webhook_url);
    j += "\",\"enable_scam\":"; j += (cfg.enable_scam ? "true" : "false");
    j += ",\"enable_tv_ad\":"; j += (cfg.enable_tv_ad ? "true" : "false");
    j += ",\"enable_web_ad\":"; j += (cfg.enable_web_ad ? "true" : "false");
    j += ",\"enable_malware\":"; j += (cfg.enable_malware ? "true" : "false");
    j += ",\"enable_ai_l2\":"; j += (cfg.enable_ai_l2 ? "true" : "false");
    j += ",\"enable_alert_push\":"; j += (cfg.enable_alert_push ? "true" : "false");
    j += "}}";

    return sendJson(req, j);
}

static esp_err_t handleLogs(httpd_req_t *req) {
    static constexpr size_t MAX_OUT = 60;
    QueryLogEntry *buf = (QueryLogEntry *)heap_caps_malloc(
        MAX_OUT * sizeof(QueryLogEntry), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!buf) buf = (QueryLogEntry *)malloc(MAX_OUT * sizeof(QueryLogEntry));
    if (!buf) return sendJson(req, "{\"items\":[]}", "500 Internal Server Error");

    size_t n = gState.getRecentQueries(buf, MAX_OUT);
    String j;
    j.reserve(n * 140 + 32);
    j += "{\"items\":[";
    for (size_t i = 0; i < n; ++i) {
        if (i) j += ",";
        j += "{\"seq\":"; j += String(buf[i].seq);
        j += ",\"t\":"; j += String(buf[i].uptimeSec);
        j += ",\"ip\":\""; j += StateStore::ipToStr(buf[i].clientIp);
        j += "\",\"domain\":\""; j += JsonUtil::escape(buf[i].domain);
        j += "\",\"qtype\":"; j += String(buf[i].qtype);
        j += ",\"action\":\""; j += actionName(buf[i].action);
        j += "\",\"cat\":\""; j += RuleEngine::categoryName(buf[i].category);
        j += "\",\"us\":"; j += String(buf[i].latencyUs);
        j += ",\"risk\":"; j += String((int)buf[i].aiRisk);
        j += "}";
    }
    j += "]}";
    free(buf);
    return sendJson(req, j);
}

static esp_err_t handleVerdicts(httpd_req_t *req) {
    static constexpr size_t MAX_OUT = 24;
    AiVerdict *buf = (AiVerdict *)heap_caps_malloc(
        MAX_OUT * sizeof(AiVerdict), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!buf) buf = (AiVerdict *)malloc(MAX_OUT * sizeof(AiVerdict));
    if (!buf) return sendJson(req, "{\"items\":[]}", "500 Internal Server Error");

    size_t n = gState.getRecentVerdicts(buf, MAX_OUT);
    String j;
    j.reserve(n * 280 + 32);
    j += "{\"items\":[";
    for (size_t i = 0; i < n; ++i) {
        if (i) j += ",";
        j += "{\"t\":"; j += String(buf[i].uptimeSec);
        j += ",\"domain\":\""; j += JsonUtil::escape(buf[i].domain);
        j += "\",\"risk\":"; j += String(buf[i].risk);
        j += ",\"category\":\""; j += JsonUtil::escape(buf[i].category);
        j += "\",\"scamType\":\""; j += JsonUtil::escape(buf[i].scamType);
        j += "\",\"advice\":\""; j += JsonUtil::escape(buf[i].advice);
        j += "\",\"autoBlocked\":"; j += (buf[i].autoBlocked ? "true" : "false");
        j += ",\"pushed\":"; j += (buf[i].pushed ? "true" : "false");
        j += "}";
    }
    j += "]}";
    free(buf);
    return sendJson(req, j);
}

static esp_err_t handleDevices(httpd_req_t *req) {
    LanDevice *buf = (LanDevice *)heap_caps_malloc(
        StateStore::LAN_DEV_CAP * sizeof(LanDevice), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!buf) buf = (LanDevice *)malloc(StateStore::LAN_DEV_CAP * sizeof(LanDevice));
    if (!buf) return sendJson(req, "{\"items\":[]}", "500 Internal Server Error");

    size_t n = gState.getDevices(buf, StateStore::LAN_DEV_CAP);
    uint32_t nowSec = millis() / 1000UL;
    String j;
    j.reserve(n * 180 + 32);
    j += "{\"items\":[";
    for (size_t i = 0; i < n; ++i) {
        if (i) j += ",";
        uint32_t ago = (nowSec >= buf[i].lastSeenSec) ? (nowSec - buf[i].lastSeenSec) : 0;
        j += "{\"ip\":\""; j += StateStore::ipToStr(buf[i].ip);
        j += "\",\"mac\":\""; j += (buf[i].hasMac ? StateStore::macToStr(buf[i].mac) : String(""));
        j += "\",\"name\":\""; j += JsonUtil::escape(buf[i].name);
        j += "\",\"trusted\":"; j += (buf[i].trusted ? "true" : "false");
        j += ",\"queries\":"; j += String(buf[i].queryCount);
        j += ",\"blocked\":"; j += String(buf[i].blockedCount);
        j += ",\"scamHits\":"; j += String(buf[i].scamHits);
        j += ",\"lastSeenAgoSec\":"; j += String(ago);
        j += "}";
    }
    j += "]}";
    free(buf);
    return sendJson(req, j);
}

static esp_err_t handleAlerts(httpd_req_t *req) {
    static constexpr size_t MAX_OUT = 32;
    AlertItem *buf = (AlertItem *)heap_caps_malloc(
        MAX_OUT * sizeof(AlertItem), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!buf) buf = (AlertItem *)malloc(MAX_OUT * sizeof(AlertItem));
    if (!buf) return sendJson(req, "{\"items\":[]}", "500 Internal Server Error");

    size_t n = gState.getRecentAlerts(buf, MAX_OUT);
    String j;
    j.reserve(n * 240 + 32);
    j += "{\"items\":[";
    for (size_t i = 0; i < n; ++i) {
        if (i) j += ",";
        j += "{\"id\":"; j += String(buf[i].id);
        j += ",\"t\":"; j += String(buf[i].uptimeSec);
        j += ",\"level\":\""; j += JsonUtil::escape(buf[i].level);
        j += "\",\"title\":\""; j += JsonUtil::escape(buf[i].title);
        j += "\",\"detail\":\""; j += JsonUtil::escape(buf[i].detail);
        j += "\",\"domain\":\""; j += JsonUtil::escape(buf[i].domain);
        j += "\",\"webhookSent\":"; j += (buf[i].webhookSent ? "true" : "false");
        j += "}";
    }
    j += "]}";
    free(buf);
    return sendJson(req, j);
}

static esp_err_t handleCustomRulesGet(httpd_req_t *req) {
    static constexpr size_t MAX_OUT = 128;
    CustomRuleItem *buf = (CustomRuleItem *)heap_caps_malloc(
        MAX_OUT * sizeof(CustomRuleItem), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!buf) buf = (CustomRuleItem *)malloc(MAX_OUT * sizeof(CustomRuleItem));
    if (!buf) return sendJson(req, "{\"items\":[]}", "500 Internal Server Error");

    size_t n = gRuleEngine.listCustomRules(buf, MAX_OUT);
    String j;
    j.reserve(n * 80 + 32);
    j += "{\"items\":[";
    for (size_t i = 0; i < n; ++i) {
        if (i) j += ",";
        j += "{\"domain\":\""; j += JsonUtil::escape(buf[i].domain);
        j += "\",\"category\":"; j += String(buf[i].category);
        j += ",\"catName\":\""; j += (buf[i].category == 0 ? "whitelist" : RuleEngine::categoryName((RuleCategory)buf[i].category));
        j += "\"}";
    }
    j += "]}";
    free(buf);
    return sendJson(req, j);
}

static esp_err_t handleCustomRulesPost(httpd_req_t *req) {
    String body = readBody(req);
    String action, domain;
    int cat = CAT_USER_BLOCK;
    JsonUtil::extractString(body, "action", action);
    JsonUtil::extractString(body, "domain", domain);
    JsonUtil::extractInt(body, "category", cat);
    domain.trim();
    domain.toLowerCase();

    if (domain.isEmpty()) {
        return sendJson(req, "{\"ok\":false,\"error\":\"域名不能为空\"}", "400 Bad Request");
    }

    bool ok = false;
    if (action == "remove") {
        ok = gRuleEngine.removeCustomRule(domain.c_str());
    } else {
        if (cat < 0 || cat > CAT_USER_BLOCK) cat = CAT_USER_BLOCK;
        ok = gRuleEngine.addCustomRule(domain.c_str(), (uint8_t)cat);
    }
    return sendJson(req, ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"操作失败\"}");
}

static esp_err_t handleAiCheck(httpd_req_t *req) {
    String body = readBody(req);
    String domain;
    JsonUtil::extractString(body, "domain", domain);
    domain.trim();
    domain.toLowerCase();
    // Strip http:// or https:// and path if user pasted a full URL
    if (domain.startsWith("http://")) domain = domain.substring(7);
    else if (domain.startsWith("https://")) domain = domain.substring(8);
    int slash = domain.indexOf('/');
    if (slash >= 0) domain = domain.substring(0, slash);
    int colon = domain.indexOf(':');
    if (colon >= 0) domain = domain.substring(0, colon);

    if (domain.length() < 3 || domain.indexOf('.') < 0) {
        return sendJson(req, "{\"ok\":false,\"error\":\"请输入有效域名或网址\"}", "400 Bad Request");
    }

    // First check L1 built-in rules
    RuleMatch l1 = gRuleEngine.match(domain.c_str(), 0xFF);

    AiVerdict v{};
    String err;
    uint32_t t0 = millis();
    bool ok = gAiAnalyzer.analyzeSync(domain.c_str(), v, err);
    uint32_t elapsed = millis() - t0;

    if (!ok) {
        String j = "{\"ok\":false,\"error\":\"" + JsonUtil::escape(err) +
                   "\",\"l1Blocked\":" + String(l1.blocked ? "true" : "false") +
                   ",\"l1Category\":\"" + RuleEngine::categoryName(l1.category) + "\"}";
        return sendJson(req, j);
    }

    String j;
    j.reserve(600);
    j += "{\"ok\":true,\"elapsedMs\":"; j += String(elapsed);
    j += ",\"l1Blocked\":"; j += (l1.blocked ? "true" : "false");
    j += ",\"l1Category\":\""; j += RuleEngine::categoryName(l1.category);
    j += "\",\"verdict\":{\"domain\":\""; j += JsonUtil::escape(v.domain);
    j += "\",\"risk\":"; j += String(v.risk);
    j += ",\"category\":\""; j += JsonUtil::escape(v.category);
    j += "\",\"scamType\":\""; j += JsonUtil::escape(v.scamType);
    j += "\",\"advice\":\""; j += JsonUtil::escape(v.advice);
    j += "\",\"autoBlocked\":"; j += (v.autoBlocked ? "true" : "false");
    j += "}}";
    return sendJson(req, j);
}

static esp_err_t handleHotReload(httpd_req_t *req) {
    hwSetHotSwapping(true);
    bool ok = gRuleEngine.hotReload();
    hwSetHotSwapping(false);
    RuleStats rs = gRuleEngine.getStats();

    String j = "{\"ok\":" + String(ok ? "true" : "false") +
               ",\"activeBank\":" + String(rs.activeBank) +
               ",\"swapCount\":" + String(rs.swapCount) +
               ",\"lastSwapMs\":" + String(rs.lastSwapMs) +
               ",\"currentBankBytes\":" + String((uint32_t)rs.currentBankBytes) +
               ",\"peakBankBytes\":" + String((uint32_t)rs.peakBankBytes) + "}";
    return sendJson(req, j);
}

static esp_err_t handleBypass(httpd_req_t *req) {
    String body = readBody(req);
    String action;
    int minutes = 10;
    JsonUtil::extractString(body, "action", action);
    JsonUtil::extractInt(body, "minutes", minutes);
    if (minutes < 1) minutes = 1;
    if (minutes > 60) minutes = 60;

    uint32_t durMs = (uint32_t)minutes * 60000UL;
    if (action == "on") gConfig.setBypass(true, durMs);
    else if (action == "off") gConfig.setBypass(false);
    else gConfig.toggleBypass(durMs);

    String j = "{\"ok\":true,\"bypassActive\":" + String(gConfig.isBypassActive() ? "true" : "false") +
               ",\"bypassRemainSec\":" + String(gConfig.bypassRemainingSec()) + "}";
    return sendJson(req, j);
}

static esp_err_t handleDeviceUpdate(httpd_req_t *req) {
    String body = readBody(req);
    String ipStr, name;
    bool trusted = false;
    JsonUtil::extractString(body, "ip", ipStr);
    JsonUtil::extractString(body, "name", name);
    JsonUtil::extractBool(body, "trusted", trusted);

    ip4_addr_t addr{};
    if (!ip4addr_aton(ipStr.c_str(), &addr)) {
        return sendJson(req, "{\"ok\":false,\"error\":\"IP 格式无效\"}", "400 Bad Request");
    }
    bool ok = gState.updateDevice(addr.addr, name.c_str(), trusted);
    return sendJson(req, ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"未找到设备\"}");
}

static esp_err_t handleConfigPost(httpd_req_t *req) {
    String body = readBody(req);
    AppConfig cfg = gConfig.get();
    bool wifiChanged = false;

    String s;
    if (JsonUtil::extractString(body, "wifi_ssid", s)) {
        if (strcmp(cfg.wifi_ssid, s.c_str()) != 0) wifiChanged = true;
        strncpy(cfg.wifi_ssid, s.c_str(), sizeof(cfg.wifi_ssid) - 1);
        cfg.wifi_ssid[sizeof(cfg.wifi_ssid) - 1] = '\0';
    }
    if (JsonUtil::extractString(body, "wifi_pass", s)) {
        if (s != "__KEEP__") {
            if (strcmp(cfg.wifi_pass, s.c_str()) != 0) wifiChanged = true;
            strncpy(cfg.wifi_pass, s.c_str(), sizeof(cfg.wifi_pass) - 1);
            cfg.wifi_pass[sizeof(cfg.wifi_pass) - 1] = '\0';
        }
    }
    if (JsonUtil::extractString(body, "upstream_dns1", s) && s.length() >= 7) {
        strncpy(cfg.upstream_dns1, s.c_str(), sizeof(cfg.upstream_dns1) - 1);
        cfg.upstream_dns1[sizeof(cfg.upstream_dns1) - 1] = '\0';
    }
    if (JsonUtil::extractString(body, "upstream_dns2", s) && s.length() >= 7) {
        strncpy(cfg.upstream_dns2, s.c_str(), sizeof(cfg.upstream_dns2) - 1);
        cfg.upstream_dns2[sizeof(cfg.upstream_dns2) - 1] = '\0';
    }
    if (JsonUtil::extractString(body, "ai_endpoint", s) && s.length() > 8) {
        strncpy(cfg.ai_endpoint, s.c_str(), sizeof(cfg.ai_endpoint) - 1);
        cfg.ai_endpoint[sizeof(cfg.ai_endpoint) - 1] = '\0';
    }
    if (JsonUtil::extractString(body, "ai_model", s) && s.length() > 1) {
        strncpy(cfg.ai_model, s.c_str(), sizeof(cfg.ai_model) - 1);
        cfg.ai_model[sizeof(cfg.ai_model) - 1] = '\0';
    }
    if (JsonUtil::extractString(body, "ai_key", s) && s.length() > 4 && s != "__KEEP__") {
        strncpy(cfg.ai_key, s.c_str(), sizeof(cfg.ai_key) - 1);
        cfg.ai_key[sizeof(cfg.ai_key) - 1] = '\0';
    }
    if (JsonUtil::extractString(body, "webhook_url", s)) {
        strncpy(cfg.webhook_url, s.c_str(), sizeof(cfg.webhook_url) - 1);
        cfg.webhook_url[sizeof(cfg.webhook_url) - 1] = '\0';
    }

    JsonUtil::extractBool(body, "enable_scam", cfg.enable_scam);
    JsonUtil::extractBool(body, "enable_tv_ad", cfg.enable_tv_ad);
    JsonUtil::extractBool(body, "enable_web_ad", cfg.enable_web_ad);
    JsonUtil::extractBool(body, "enable_malware", cfg.enable_malware);
    JsonUtil::extractBool(body, "enable_ai_l2", cfg.enable_ai_l2);
    JsonUtil::extractBool(body, "enable_alert_push", cfg.enable_alert_push);

    gConfig.save(cfg);
    if (wifiChanged) {
        requestWifiReconnect();
    }
    return sendJson(req, String("{\"ok\":true,\"wifiReconnect\":") + (wifiChanged ? "true}" : "false}"));
}

static esp_err_t handleWifiScan(httpd_req_t *req) {
    int n = WiFi.scanNetworks(false, false);
    String j = "{\"items\":[";
    if (n > 0) {
        int lim = n > 20 ? 20 : n;
        for (int i = 0; i < lim; ++i) {
            if (i) j += ",";
            j += "{\"ssid\":\""; j += JsonUtil::escape(WiFi.SSID(i));
            j += "\",\"rssi\":"; j += String(WiFi.RSSI(i));
            j += ",\"open\":"; j += (WiFi.encryptionType(i) == WIFI_AUTH_OPEN ? "true" : "false");
            j += "}";
        }
    }
    WiFi.scanDelete();
    j += "]}";
    return sendJson(req, j);
}

static esp_err_t handleWebhookTest(httpd_req_t *req) {
    AppConfig cfg = gConfig.get();
    String body = readBody(req);
    String url;
    if (!JsonUtil::extractString(body, "webhook_url", url) || url.isEmpty()) {
        url = cfg.webhook_url;
    }
    if (url.isEmpty()) {
        return sendJson(req, "{\"ok\":false,\"error\":\"请先填写子女告警推送地址（支持 Server酱/Bark/PushPlus/钉钉/飞书/企业微信）\"}");
    }
    int code = 0;
    bool ok = gAiAnalyzer.sendWebhookNow(
        url.c_str(),
        "【AI家庭守护盒】子女告警通道测试成功",
        "这是一条来自家庭反诈硬件守护盒的测试通知。当家中老人误点高危诈骗链接或陌生设备蹭网时，您将第一时间收到类似提醒。",
        code);
    String j = "{\"ok\":" + String(ok ? "true" : "false") + ",\"httpCode\":" + String(code) + "}";
    return sendJson(req, j);
}

static esp_err_t handleWildcardGet(httpd_req_t *req) {
    String host = getHeaderStr(req, "Host");
    if (!isManagementHost(host)) {
        return sendGzipHtml(req, WARNING_HTML_GZ, WARNING_HTML_GZ_LEN);
    }
    // Captive portal or unknown path on management host -> redirect to /
    httpd_resp_set_status(req, "302 Found");
    httpd_resp_set_hdr(req, "Location", "/");
    return httpd_resp_send(req, nullptr, 0);
}

// ---------------- Server Init ----------------

bool GuardWebServer::begin() {
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.server_port = 80;
    config.stack_size = 10240; // Needed for TLS sync AI check / webhook test
    config.core_id = 0;
    config.max_uri_handlers = 22;
    config.max_open_sockets = 7;
    config.lru_purge_enable = true;
    config.uri_match_fn = httpd_uri_match_wildcard;

    if (httpd_start(&_server, &config) != ESP_OK) {
        Serial.println("[WEB] Failed to start HTTP server");
        return false;
    }

    const httpd_uri_t routes[] = {
        {"/",                  HTTP_GET,  handleRoot,            nullptr},
        {"/warning",           HTTP_GET,  handleWarningPage,     nullptr},
        {"/api/warn-info",     HTTP_GET,  handleWarnInfo,        nullptr},
        {"/api/status",        HTTP_GET,  handleStatus,          nullptr},
        {"/api/logs",          HTTP_GET,  handleLogs,            nullptr},
        {"/api/verdicts",      HTTP_GET,  handleVerdicts,        nullptr},
        {"/api/devices",       HTTP_GET,  handleDevices,         nullptr},
        {"/api/alerts",        HTTP_GET,  handleAlerts,          nullptr},
        {"/api/custom-rules",  HTTP_GET,  handleCustomRulesGet,  nullptr},
        {"/api/custom-rules",  HTTP_POST, handleCustomRulesPost, nullptr},
        {"/api/ai/check",      HTTP_POST, handleAiCheck,         nullptr},
        {"/api/rules/reload",  HTTP_POST, handleHotReload,       nullptr},
        {"/api/bypass",        HTTP_POST, handleBypass,          nullptr},
        {"/api/device/update", HTTP_POST, handleDeviceUpdate,    nullptr},
        {"/api/config",        HTTP_POST, handleConfigPost,      nullptr},
        {"/api/wifi/scan",     HTTP_GET,  handleWifiScan,        nullptr},
        {"/api/webhook/test",  HTTP_POST, handleWebhookTest,     nullptr},
        {"/*",                 HTTP_GET,  handleWildcardGet,     nullptr},
    };

    for (const auto &r : routes) {
        httpd_register_uri_handler(_server, &r);
    }

    Serial.println("[WEB] Host-aware HTTP dashboard & anti-scam warning server running on :80 (Core 0)");
    return true;
}
