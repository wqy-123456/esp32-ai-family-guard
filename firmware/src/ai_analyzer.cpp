#include "ai_analyzer.h"
#include "config.h"
#include "rule_engine.h"
#include "json_util.h"
#include "hw_status.h"
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <cstring>
#include <cctype>

AiAnalyzer gAiAnalyzer;

static const char *SUSPICIOUS_TLDS[] = {
    ".xyz", ".top", ".cc", ".vip", ".icu", ".buzz", ".click",
    ".loan", ".win", ".gq", ".tk", ".ml", ".cf", ".work", ".club", ".pw", ".bid"
};

static const char *SUSPICIOUS_KEYWORDS[] = {
    "yibao", "shebao", "kuaidi", "lipei", "butie", "hongbao", "tuikuan",
    "kefu", "zhongjiang", "tixian", "lingqu", "shengji", "jiechu", "dongjie",
    "icbc", "alipay", "wechat", "weixin", "taobao", "douyin", "unionpay",
    "verify", "unfreeze", "refund", "subsidy", "claim", "lottery", "bank",
    "secure", "login", "signin", "wallet", "parcel", "delivery", "gov-cn",
    "tax-refund", "apk", "scam", "phish", "fake", "bonus", "pension"
};

static const char *SAFE_COMMON_SUFFIXES[] = {
    ".apple.com", ".icloud.com", ".microsoft.com", ".windows.com", ".windowsupdate.com",
    ".qq.com", ".weixin.qq.com", ".baidu.com", ".aliyuncs.com", ".aliyun.com",
    ".taobao.com", ".tmall.com", ".jd.com", ".bilibili.com", ".zhihu.com",
    ".douyin.com", ".bytedance.com", ".mi.com", ".xiaomi.com", ".huawei.com",
    ".github.com", ".googleapis.com", ".gstatic.com", ".cloudflare.com",
    ".local", ".lan", ".home", ".arpa"
};

static bool endsWithCI(const char *str, const char *suffix) {
    size_t sl = strlen(str);
    size_t fl = strlen(suffix);
    if (sl < fl) return false;
    return strcasecmp(str + sl - fl, suffix) == 0;
}

bool AiAnalyzer::isSuspiciousDomain(const char *domain) {
    if (!domain || strlen(domain) < 5) return false;

    char low[100];
    size_t n = 0;
    while (domain[n] && n < sizeof(low) - 1) {
        low[n] = (char)tolower((unsigned char)domain[n]);
        n++;
    }
    low[n] = '\0';

    // Skip well-known safe mainstream domains to save API quota & latency
    for (const char *sf : SAFE_COMMON_SUFFIXES) {
        if (endsWithCI(low, sf) || strcmp(low, sf + 1) == 0) {
            return false;
        }
    }

    int score = 0;

    // 1. Punycode internationalized spoofing
    if (strstr(low, "xn--")) score += 3;

    // 2. High-risk TLD commonly abused by short-lived scam sites
    for (const char *tld : SUSPICIOUS_TLDS) {
        if (endsWithCI(low, tld)) {
            score += 2;
            break;
        }
    }

    // 3. Phishing / Chinese scam lure keywords
    int kwHits = 0;
    for (const char *kw : SUSPICIOUS_KEYWORDS) {
        if (strstr(low, kw)) {
            kwHits++;
            if (kwHits >= 2) break;
        }
    }
    score += kwHits * 2;

    // 4. Excessive hyphens or digits in main label (typical fake bank/subsidy sites or DGA)
    int hyphens = 0, digits = 0;
    for (size_t i = 0; i < n; ++i) {
        if (low[i] == '-') hyphens++;
        else if (isdigit((unsigned char)low[i])) digits++;
    }
    if (hyphens >= 2) score += 2;
    if (digits >= 5 && n > 14) score += 1;

    return score >= 3;
}

bool AiAnalyzer::begin() {
    _aiQueue = xQueueCreate(24, sizeof(AiJob));
    _whQueue = xQueueCreate(16, sizeof(WebhookJob));
    _httpMtx = xSemaphoreCreateMutex();
    if (!_aiQueue || !_whQueue || !_httpMtx) return false;

    BaseType_t ok = xTaskCreatePinnedToCore(
        taskEntry, "aiTask", 12288, this, 2, &_task, 0);
    return ok == pdPASS;
}

uint32_t AiAnalyzer::queueDepth() const {
    return _aiQueue ? (uint32_t)uxQueueMessagesWaiting(_aiQueue) : 0;
}

bool AiAnalyzer::enqueue(const char *domain, uint32_t clientIp, bool manual) {
    if (!_aiQueue || !domain || !domain[0]) return false;

    AiVerdict existing;
    if (!manual && gState.getAiVerdict(domain, existing)) {
        return false; // already analyzed
    }

    AiJob job{};
    strncpy(job.domain, domain, sizeof(job.domain) - 1);
    job.clientIp = clientIp;
    job.manual = manual;

    if (xQueueSend(_aiQueue, &job, 0) != pdTRUE) {
        gState.incAiDropped();
        return false;
    }
    return true;
}

bool AiAnalyzer::enqueueWebhook(uint32_t alertId, const char *title, const char *body) {
    if (!_whQueue) return false;
    AppConfig cfg = gConfig.get();
    if (!cfg.enable_alert_push || cfg.webhook_url[0] == '\0') return false;

    WebhookJob job{};
    job.alertId = alertId;
    strncpy(job.title, title ? title : "家庭安全守护告警", sizeof(job.title) - 1);
    strncpy(job.body, body ? body : "", sizeof(job.body) - 1);
    return xQueueSend(_whQueue, &job, 0) == pdTRUE;
}

void AiAnalyzer::taskEntry(void *arg) {
    static_cast<AiAnalyzer *>(arg)->taskLoop();
}

void AiAnalyzer::taskLoop() {
    AiJob aiJob{};
    WebhookJob whJob{};
    for (;;) {
        // Prioritize pending webhook pushes first (fast)
        if (xQueueReceive(_whQueue, &whJob, 0) == pdTRUE) {
            AppConfig cfg = gConfig.get();
            if (cfg.webhook_url[0] && WiFi.status() == WL_CONNECTED) {
                int code = 0;
                if (sendWebhookNow(cfg.webhook_url, whJob.title, whJob.body, code)) {
                    if (whJob.alertId > 0) gState.markAlertWebhookSent(whJob.alertId);
                }
            }
            vTaskDelay(pdMS_TO_TICKS(50));
            continue;
        }

        if (xQueueReceive(_aiQueue, &aiJob, pdMS_TO_TICKS(200)) == pdTRUE) {
            AiVerdict existing;
            if (!aiJob.manual && gState.getAiVerdict(aiJob.domain, existing)) {
                continue;
            }
            AiVerdict v{};
            String err;
            if (evaluateWithQwen(aiJob.domain, v, err)) {
                applyVerdict(v, aiJob.clientIp, aiJob.manual);
            } else {
                gState.incAiStats(false, false);
                Serial.printf("[AI] Evaluate %s failed: %s\n", aiJob.domain, err.c_str());
            }
        }
    }
}

bool AiAnalyzer::analyzeSync(const char *domain, AiVerdict &outVerdict, String &outError) {
    if (!domain || !domain[0]) {
        outError = "empty domain";
        return false;
    }
    bool ok = evaluateWithQwen(domain, outVerdict, outError);
    if (ok) {
        applyVerdict(outVerdict, 0, true);
    } else {
        gState.incAiStats(false, false);
    }
    return ok;
}

bool AiAnalyzer::evaluateWithQwen(const char *domain, AiVerdict &outVerdict, String &outError) {
    AppConfig cfg = gConfig.get();
    if (!cfg.ai_key[0]) {
        outError = "API Key 未配置";
        return false;
    }
    if (WiFi.status() != WL_CONNECTED) {
        outError = "开发板未连接上级 Wi-Fi，无法访问云端 AI";
        return false;
    }

    if (xSemaphoreTake(_httpMtx, pdMS_TO_TICKS(15000)) != pdTRUE) {
        outError = "AI 引擎正忙，请稍后重试";
        return false;
    }

    hwSetAiBusy(true);
    bool success = false;

    String prompt =
        "你是中国家庭网络安全与反诈专家。请仅根据下面这个域名，判断它是否可能是针对中老年人的钓鱼诈骗网站、仿冒官方/银行/快递/医保网站、恶意APK诱导下载站、广告追踪站或正常网站。"
        "请严格只输出一行合法JSON，不要Markdown代码块，不要额外文字，格式："
        "{\"risk\":0到100整数,\"category\":\"scam或phishing或malware或ad或safe\","
        "\"scam_type\":\"8字以内中文类型如仿冒医保补贴或正常站点\","
        "\"advice\":\"45字以内给爸妈看的大白话提醒\"}。"
        "待研判域名：";
    prompt += domain;

    String reqBody = "{\"model\":\"";
    reqBody += JsonUtil::escape(cfg.ai_model[0] ? cfg.ai_model : "qwen4-35b-a3b");
    reqBody += "\",\"enable_thinking\":false,\"temperature\":0.1,\"max_tokens\":220,\"messages\":[{\"role\":\"user\",\"content\":\"";
    reqBody += JsonUtil::escape(prompt);
    reqBody += "\"}]}";

    WiFiClientSecure client;
    client.setInsecure();
    client.setHandshakeTimeout(10);

    HTTPClient http;
    http.setTimeout(12000);
    http.setReuse(false);

    if (http.begin(client, cfg.ai_endpoint)) {
        http.addHeader("Content-Type", "application/json");
        String auth = "Bearer ";
        auth += cfg.ai_key;
        http.addHeader("Authorization", auth);

        int code = http.POST((uint8_t *)reqBody.c_str(), reqBody.length());
        if (code == 200) {
            String resp = http.getString();
            String content;
            // Extract choices[0].message.content
            int msgPos = resp.indexOf("\"message\"");
            if (msgPos < 0) msgPos = 0;
            if (JsonUtil::extractString(resp, "content", content, msgPos)) {
                int risk = 0;
                String cat, scamType, advice;
                bool hasRisk = JsonUtil::extractInt(content, "risk", risk);
                JsonUtil::extractString(content, "category", cat);
                JsonUtil::extractString(content, "scam_type", scamType);
                JsonUtil::extractString(content, "advice", advice);

                if (hasRisk) {
                    if (risk < 0) risk = 0;
                    if (risk > 100) risk = 100;
                    memset(&outVerdict, 0, sizeof(outVerdict));
                    outVerdict.valid = true;
                    outVerdict.uptimeSec = millis() / 1000;
                    strncpy(outVerdict.domain, domain, sizeof(outVerdict.domain) - 1);
                    outVerdict.risk = (uint8_t)risk;
                    strncpy(outVerdict.category, cat.length() ? cat.c_str() : (risk >= 70 ? "scam" : "safe"),
                            sizeof(outVerdict.category) - 1);
                    strncpy(outVerdict.scamType, scamType.length() ? scamType.c_str() : (risk >= 70 ? "疑似高危诈骗" : "未见明显异常"),
                            sizeof(outVerdict.scamType) - 1);
                    strncpy(outVerdict.advice, advice.length() ? advice.c_str() : "请勿轻易输入验证码或银行卡号，可先联系子女核实。",
                            sizeof(outVerdict.advice) - 1);
                    outVerdict.autoBlocked = (risk >= 70);
                    success = true;
                } else {
                    outError = "AI 返回格式异常: " + content.substring(0, 80);
                }
            } else {
                outError = "未解析到 AI 回复内容";
            }
        } else {
            String body = http.getString();
            outError = "HTTP " + String(code);
            if (body.length() > 0) outError += ": " + body.substring(0, 96);
        }
        http.end();
    } else {
        outError = "无法连接 AI HTTPS 接口";
    }

    hwSetAiBusy(false);
    xSemaphoreGive(_httpMtx);
    return success;
}

void AiAnalyzer::applyVerdict(const AiVerdict &v, uint32_t clientIp, bool manual) {
    AiVerdict saved = v;
    bool highRisk = (saved.risk >= 70);
    saved.autoBlocked = highRisk;

    if (highRisk) {
        // Strip leading "www." so permanent L1 rule blocks apex domain + all subdomains
        const char *ruleDom = saved.domain;
        if (strncasecmp(ruleDom, "www.", 4) == 0 && strchr(ruleDom + 4, '.') != nullptr) {
            ruleDom += 4;
        }
        gRuleEngine.addCustomRule(ruleDom, CAT_AI_BLOCK);
        hwFlashScamAlert();

        String title = String("AI已永久封禁高危诈骗: ") + saved.scamType;
        String detail = String("域名 ") + ruleDom + " (风险 " + String(saved.risk) + "分，已永久写入常态反诈库)";
        if (clientIp != 0) {
            detail += " | 来源 " + StateStore::ipToStr(clientIp);
        }
        detail += " | 建议: " + String(saved.advice);

        uint32_t alertId = gState.addAlert("high", title.c_str(), detail.c_str(), saved.domain, false);
        saved.pushed = enqueueWebhook(alertId, title.c_str(), detail.c_str());
    } else if (saved.risk >= 45 && !manual) {
        String title = String("AI发现可疑域名: ") + saved.scamType;
        String detail = String("域名 ") + saved.domain + " (风险 " + String(saved.risk) + "分) - " + saved.advice;
        gState.addAlert("warn", title.c_str(), detail.c_str(), saved.domain, false);
    }

    gState.putAiVerdict(saved);
    gState.incAiStats(true, highRisk);
    Serial.printf("[AI] %s => risk=%u cat=%s type=%s blocked=%d\n",
                  saved.domain, saved.risk, saved.category, saved.scamType, saved.autoBlocked ? 1 : 0);
}

bool AiAnalyzer::sendWebhookNow(const char *url, const char *title, const char *body, int &outHttpCode) {
    outHttpCode = -1;
    if (!url || !url[0] || WiFi.status() != WL_CONNECTED) return false;
    if (xSemaphoreTake(_httpMtx, pdMS_TO_TICKS(10000)) != pdTRUE) return false;

    String u(url);
    String t(title ? title : "家庭反诈守护盒告警");
    String b(body ? body : "");

    WiFiClientSecure sclient;
    WiFiClient pclient;
    sclient.setInsecure();

    HTTPClient http;
    http.setTimeout(8000);
    bool isHttps = u.startsWith("https://");
    bool ok = false;

    // Auto-detect popular Chinese personal push services:
    // 1) Bark (https://api.day.app/<key>/ or contains day.app)
    // 2) ServerChan (sctapi.ftqq.com)
    // 3) PushPlus (pushplus.plus)
    // 4) DingTalk / WeCom / Feishu / Generic JSON webhook
    if (u.indexOf("day.app") >= 0) {
        String full = u;
        if (!full.endsWith("/")) full += "/";
        full += JsonUtil::urlEncode(t) + "/" + JsonUtil::urlEncode(b);
        if (isHttps ? http.begin(sclient, full) : http.begin(pclient, full)) {
            outHttpCode = http.GET();
            ok = (outHttpCode >= 200 && outHttpCode < 300);
            http.end();
        }
    } else if (u.indexOf("ftqq.com") >= 0) {
        if (isHttps ? http.begin(sclient, u) : http.begin(pclient, u)) {
            http.addHeader("Content-Type", "application/x-www-form-urlencoded");
            String payload = "title=" + JsonUtil::urlEncode(t) + "&desp=" + JsonUtil::urlEncode(b);
            outHttpCode = http.POST(payload);
            ok = (outHttpCode >= 200 && outHttpCode < 300);
            http.end();
        }
    } else if (u.indexOf("pushplus") >= 0) {
        if (isHttps ? http.begin(sclient, u) : http.begin(pclient, u)) {
            http.addHeader("Content-Type", "application/json");
            String payload = "{\"title\":\"" + JsonUtil::escape(t) + "\",\"content\":\"" + JsonUtil::escape(b) + "\"}";
            outHttpCode = http.POST(payload);
            ok = (outHttpCode >= 200 && outHttpCode < 300);
            http.end();
        }
    } else if (u.indexOf("oapi.dingtalk.com") >= 0 || u.indexOf("qyapi.weixin.qq.com") >= 0) {
        if (isHttps ? http.begin(sclient, u) : http.begin(pclient, u)) {
            http.addHeader("Content-Type", "application/json");
            String payload = "{\"msgtype\":\"text\",\"text\":{\"content\":\"[" + JsonUtil::escape(t) + "]\\n" + JsonUtil::escape(b) + "\"}}";
            outHttpCode = http.POST(payload);
            ok = (outHttpCode >= 200 && outHttpCode < 300);
            http.end();
        }
    } else if (u.indexOf("feishu.cn") >= 0 || u.indexOf("larksuite.com") >= 0) {
        if (isHttps ? http.begin(sclient, u) : http.begin(pclient, u)) {
            http.addHeader("Content-Type", "application/json");
            String payload = "{\"msg_type\":\"text\",\"content\":{\"text\":\"[" + JsonUtil::escape(t) + "]\\n" + JsonUtil::escape(b) + "\"}}";
            outHttpCode = http.POST(payload);
            ok = (outHttpCode >= 200 && outHttpCode < 300);
            http.end();
        }
    } else {
        if (isHttps ? http.begin(sclient, u) : http.begin(pclient, u)) {
            http.addHeader("Content-Type", "application/json");
            String payload = "{\"title\":\"" + JsonUtil::escape(t) + "\",\"content\":\"" + JsonUtil::escape(b) + "\",\"source\":\"esp32-ai-guard\"}";
            outHttpCode = http.POST(payload);
            ok = (outHttpCode >= 200 && outHttpCode < 300);
            http.end();
        }
    }

    xSemaphoreGive(_httpMtx);
    return ok;
}
