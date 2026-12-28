#include "dns_server.h"
#include "config.h"
#include "rule_engine.h"
#include "state_store.h"
#include "ai_analyzer.h"
#include "hw_status.h"
#include <WiFi.h>
#include <esp_timer.h>
#include <lwip/inet.h>
#include <cstring>
#include <cctype>

DnsGuardServer gDnsServer;

bool DnsGuardServer::begin() {
    BaseType_t ok = xTaskCreatePinnedToCore(
        taskEntry, "dnsTask", 6144, this, 5, &_task, 1);
    return ok == pdPASS;
}

void DnsGuardServer::taskEntry(void *arg) {
    static_cast<DnsGuardServer *>(arg)->taskLoop();
}

int DnsGuardServer::parseQuestion(const uint8_t *pkt, int len, char *outDomain, size_t domCap, uint16_t &outQtype) {
    if (len < 17) return -1;
    uint16_t qdcount = ((uint16_t)pkt[4] << 8) | pkt[5];
    if (qdcount < 1) return -1;

    int pos = 12;
    size_t dpos = 0;
    while (pos < len) {
        uint8_t l = pkt[pos++];
        if (l == 0) break;
        if ((l & 0xC0) != 0) return -1; // compression in question unsupported
        if (pos + l > len) return -1;
        if (dpos > 0 && dpos + 1 < domCap) outDomain[dpos++] = '.';
        for (uint8_t i = 0; i < l; ++i) {
            if (dpos + 1 < domCap) {
                outDomain[dpos++] = (char)tolower(pkt[pos + i]);
            }
        }
        pos += l;
    }
    outDomain[dpos] = '\0';
    if (pos + 4 > len) return -1;
    outQtype = ((uint16_t)pkt[pos] << 8) | pkt[pos + 1];
    return pos + 4;
}

int DnsGuardServer::buildSyntheticReply(const uint8_t *req, int reqLen, int qEnd, uint16_t qtype,
                                        uint32_t ipNetOrder, bool hasAnswer, uint32_t ttlSec,
                                        uint8_t *out, size_t outCap) {
    if (qEnd < 12 || qEnd > reqLen) return -1;
    size_t needed = (size_t)qEnd + (hasAnswer && qtype == 1 ? 16 : 0);
    if (needed > outCap) return -1;

    memcpy(out, req, qEnd);
    out[2] = 0x81; // QR=1, Opcode=0, AA=0, TC=0, RD=1
    out[3] = 0x80; // RA=1, Z=0, RCODE=0 (NOERROR)
    out[4] = 0x00; out[5] = 0x01; // QDCOUNT = 1
    out[6] = 0x00; out[7] = (hasAnswer && qtype == 1) ? 0x01 : 0x00; // ANCOUNT
    out[8] = 0x00; out[9] = 0x00; // NSCOUNT
    out[10] = 0x00; out[11] = 0x00; // ARCOUNT

    int pos = qEnd;
    if (hasAnswer && qtype == 1) {
        out[pos++] = 0xC0; out[pos++] = 0x0C; // Name pointer to offset 12
        out[pos++] = 0x00; out[pos++] = 0x01; // TYPE A
        out[pos++] = 0x00; out[pos++] = 0x01; // CLASS IN
        out[pos++] = (uint8_t)((ttlSec >> 24) & 0xFF);
        out[pos++] = (uint8_t)((ttlSec >> 16) & 0xFF);
        out[pos++] = (uint8_t)((ttlSec >> 8) & 0xFF);
        out[pos++] = (uint8_t)(ttlSec & 0xFF);
        out[pos++] = 0x00; out[pos++] = 0x04; // RDLENGTH = 4
        memcpy(out + pos, &ipNetOrder, 4);
        pos += 4;
    }
    return pos;
}

int DnsGuardServer::buildErrorReply(const uint8_t *req, int reqLen, uint8_t rcode, uint8_t *out, size_t outCap) {
    if (reqLen < 12 || (size_t)reqLen > outCap) return -1;
    memcpy(out, req, reqLen);
    out[2] = 0x81;
    out[3] = (uint8_t)(0x80 | (rcode & 0x0F));
    out[6] = 0; out[7] = 0;
    out[8] = 0; out[9] = 0;
    out[10] = 0; out[11] = 0;
    return reqLen;
}

uint32_t DnsGuardServer::selectBoardIpForClient(uint32_t clientIpNetOrder) {
    uint32_t apIp = (uint32_t)WiFi.softAPIP();
    uint32_t staIp = (WiFi.status() == WL_CONNECTED) ? (uint32_t)WiFi.localIP() : 0;
    if (apIp != 0 && (clientIpNetOrder & 0x00FFFFFFU) == (apIp & 0x00FFFFFFU)) {
        return apIp;
    }
    if (staIp != 0) return staIp;
    return apIp;
}

bool DnsGuardServer::shouldEmitScamAlert(const char *domain) {
    uint32_t now = millis();
    int freeIdx = 0;
    uint32_t oldest = 0xFFFFFFFFU;
    for (int i = 0; i < 8; ++i) {
        if (_recentAlerts[i].domain[0] && strcasecmp(_recentAlerts[i].domain, domain) == 0) {
            if (now - _recentAlerts[i].tsMs < 60000UL) {
                return false;
            }
            _recentAlerts[i].tsMs = now;
            return true;
        }
        if (_recentAlerts[i].tsMs < oldest) {
            oldest = _recentAlerts[i].tsMs;
            freeIdx = i;
        }
    }
    strncpy(_recentAlerts[freeIdx].domain, domain, sizeof(_recentAlerts[freeIdx].domain) - 1);
    _recentAlerts[freeIdx].domain[sizeof(_recentAlerts[freeIdx].domain) - 1] = '\0';
    _recentAlerts[freeIdx].tsMs = now;
    return true;
}

void DnsGuardServer::countAndUpdateInflight() {
    uint32_t n = 0;
    for (size_t i = 0; i < MAX_INFLIGHT; ++i) {
        if (_pool[i].active) n++;
    }
    gState.updateDnsInflight(n);
}

void DnsGuardServer::taskLoop() {
    // Wait briefly until network stack is initialized
    vTaskDelay(pdMS_TO_TICKS(300));

    _listenSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    _upSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (_listenSock < 0 || _upSock < 0) {
        Serial.println("[DNS] Failed to allocate UDP sockets");
        vTaskDelete(nullptr);
        return;
    }

    int reuse = 1;
    setsockopt(_listenSock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    int rcvBuf = 16384;
    setsockopt(_listenSock, SOL_SOCKET, SO_RCVBUF, &rcvBuf, sizeof(rcvBuf));

    struct sockaddr_in bindAddr{};
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_port = htons(53);
    bindAddr.sin_addr.s_addr = INADDR_ANY;

    if (bind(_listenSock, (struct sockaddr *)&bindAddr, sizeof(bindAddr)) < 0) {
        Serial.println("[DNS] Failed to bind UDP port 53");
        close(_listenSock);
        close(_upSock);
        vTaskDelete(nullptr);
        return;
    }

    struct sockaddr_in upBind{};
    upBind.sin_family = AF_INET;
    upBind.sin_port = 0;
    upBind.sin_addr.s_addr = INADDR_ANY;
    bind(_upSock, (struct sockaddr *)&upBind, sizeof(upBind));

    int fl = fcntl(_listenSock, F_GETFL, 0);
    fcntl(_listenSock, F_SETFL, fl | O_NONBLOCK);
    fl = fcntl(_upSock, F_GETFL, 0);
    fcntl(_upSock, F_SETFL, fl | O_NONBLOCK);

    Serial.println("[DNS] Concurrent UDP DNS guard listening on :53 (32-slot pool, Core 1)");

    uint8_t rxBuf[512];
    uint32_t lastSweep = millis();

    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(_listenSock, &rfds);
        FD_SET(_upSock, &rfds);
        int maxFd = (_listenSock > _upSock ? _listenSock : _upSock) + 1;

        struct timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 25000; // 25ms tick

        int ret = select(maxFd, &rfds, nullptr, nullptr, &tv);
        if (ret > 0) {
            if (FD_ISSET(_listenSock, &rfds)) {
                for (int burst = 0; burst < 8; ++burst) {
                    struct sockaddr_in from{};
                    socklen_t fromLen = sizeof(from);
                    int n = recvfrom(_listenSock, rxBuf, sizeof(rxBuf), 0, (struct sockaddr *)&from, &fromLen);
                    if (n <= 0) break;
                    handleClientPacket(rxBuf, n, from);
                }
            }
            if (FD_ISSET(_upSock, &rfds)) {
                for (int burst = 0; burst < 8; ++burst) {
                    struct sockaddr_in from{};
                    socklen_t fromLen = sizeof(from);
                    int n = recvfrom(_upSock, rxBuf, sizeof(rxBuf), 0, (struct sockaddr *)&from, &fromLen);
                    if (n <= 0) break;
                    handleUpstreamPacket(rxBuf, n);
                }
            }
        }

        uint32_t now = millis();
        if (now - lastSweep >= 200) {
            lastSweep = now;
            sweepTimeouts();
        }
    }
}

void DnsGuardServer::handleClientPacket(uint8_t *buf, int len, const struct sockaddr_in &from) {
    int64_t t0 = esp_timer_get_time();
    char domain[96];
    uint16_t qtype = 0;
    int qEnd = parseQuestion(buf, len, domain, sizeof(domain), qtype);
    if (qEnd < 0 || domain[0] == '\0') return;

    uint32_t clientIp = from.sin_addr.s_addr;
    uint8_t reply[512];

    // 1. Local management domains always resolve directly to board IP
    if (strcasecmp(domain, "guard.home") == 0 ||
        strcasecmp(domain, "ai-guard.local") == 0 ||
        strcasecmp(domain, "homeguard.local") == 0) {
        uint32_t ip = selectBoardIpForClient(clientIp);
        int rlen = buildSyntheticReply(buf, len, qEnd, qtype, ip, (qtype == 1), 30, reply, sizeof(reply));
        if (rlen > 0) sendto(_listenSock, reply, rlen, 0, (const struct sockaddr *)&from, sizeof(from));
        uint16_t dt = (uint16_t)min<int64_t>(65535, esp_timer_get_time() - t0);
        gState.recordQuery(clientIp, domain, qtype, ACT_ALLOW, CAT_NONE, dt);
        return;
    }

    AppConfig cfg = gConfig.get();
    bool bypass = gConfig.isBypassActive();

    // 2. Build enabled category bitmask
    uint8_t mask = (1U << CAT_AI_BLOCK) | (1U << CAT_USER_BLOCK);
    if (cfg.enable_scam) mask |= (1U << CAT_SCAM);
    if (cfg.enable_tv_ad) mask |= (1U << CAT_TV_AD);
    if (cfg.enable_web_ad) mask |= (1U << CAT_WEB_AD);
    if (cfg.enable_malware) mask |= (1U << CAT_MALWARE);

    // 3. L1 PSRAM RCU lookup (microsecond latency, lock-free)
    RuleMatch m = gRuleEngine.match(domain, mask);

    if (m.blocked && !bypass) {
        bool isHighRisk = (m.category == CAT_SCAM || m.category == CAT_MALWARE || m.category == CAT_AI_BLOCK);
        uint32_t answerIp = isHighRisk ? selectBoardIpForClient(clientIp) : 0; // 0.0.0.0 for ads
        bool giveAnswer = (qtype == 1); // For AAAA/HTTPS return empty NOERROR so browser falls back cleanly
        int rlen = buildSyntheticReply(buf, len, qEnd, qtype, answerIp, giveAnswer, isHighRisk ? 10 : 60, reply, sizeof(reply));
        if (rlen > 0) sendto(_listenSock, reply, rlen, 0, (const struct sockaddr *)&from, sizeof(from));

        QueryAction act = (m.category == CAT_AI_BLOCK) ? ACT_BLOCK_AI : ACT_BLOCK_L1;
        uint16_t dt = (uint16_t)min<int64_t>(65535, esp_timer_get_time() - t0);

        int8_t riskScore = -1;
        AiVerdict av;
        if (gState.getAiVerdict(domain, av)) riskScore = (int8_t)av.risk;
        gState.recordQuery(clientIp, domain, qtype, act, m.category, dt, riskScore);

        if (isHighRisk) {
            hwFlashScamAlert();
            if (shouldEmitScamAlert(domain)) {
                String title = String("拦截高危网站: ") + domain;
                String detail = String("设备 ") + StateStore::ipToStr(clientIp) +
                                " 尝试访问疑似诈骗/高危域 (" + RuleEngine::categoryName(m.category) +
                                ")，已自动拦截并弹出红牌警示页";
                uint32_t aid = gState.addAlert("high", title.c_str(), detail.c_str(), domain, false);
                gAiAnalyzer.enqueueWebhook(aid, title.c_str(), detail.c_str());
            }
        }
        return;
    }

    // 4. L2 Async AI semantic check on suspicious unknown domains (non-blocking)
    if (!m.whitelisted && !m.blocked && cfg.enable_ai_l2 && cfg.ai_key[0] &&
        (qtype == 1 || qtype == 28 || qtype == 65)) {
        if (AiAnalyzer::isSuspiciousDomain(domain)) {
            gAiAnalyzer.enqueue(domain, clientIp, false);
        }
    }

    // 5. Fast PSRAM DNS response cache lookup
    uint16_t cachedLen = 0;
    if (gState.lookupDnsCache(domain, qtype, reply, &cachedLen, sizeof(reply))) {
        reply[0] = buf[0];
        reply[1] = buf[1];
        sendto(_listenSock, reply, cachedLen, 0, (const struct sockaddr *)&from, sizeof(from));
        uint16_t dt = (uint16_t)min<int64_t>(65535, esp_timer_get_time() - t0);
        gState.recordQuery(clientIp, domain, qtype, bypass && m.blocked ? ACT_BYPASS : ACT_CACHE, CAT_NONE, dt);
        return;
    }

    // 6. If no STA internet uplink, return SERVFAIL cleanly instead of stalling
    if (WiFi.status() != WL_CONNECTED) {
        int rlen = buildErrorReply(buf, len, 2 /* SERVFAIL */, reply, sizeof(reply));
        if (rlen > 0) sendto(_listenSock, reply, rlen, 0, (const struct sockaddr *)&from, sizeof(from));
        uint16_t dt = (uint16_t)min<int64_t>(65535, esp_timer_get_time() - t0);
        gState.recordQuery(clientIp, domain, qtype, bypass && m.blocked ? ACT_BYPASS : ACT_ALLOW, CAT_NONE, dt);
        return;
    }

    // 7. Allocate slot in concurrent upstream transaction pool
    int slot = -1;
    uint32_t now = millis();
    uint32_t oldestMs = 0xFFFFFFFFU;
    int oldestSlot = 0;
    for (size_t i = 0; i < MAX_INFLIGHT; ++i) {
        if (!_pool[i].active) {
            slot = (int)i;
            break;
        }
        if (_pool[i].createdMs < oldestMs) {
            oldestMs = _pool[i].createdMs;
            oldestSlot = (int)i;
        }
    }
    if (slot < 0) slot = oldestSlot;

    uint16_t clientTxId = ((uint16_t)buf[0] << 8) | buf[1];
    _txSeq++;
    uint16_t upTxId = (uint16_t)(((_txSeq & 0x07FFU) << 5) | ((uint16_t)slot & 0x1FU));

    PendingTx &tx = _pool[slot];
    tx.active = true;
    tx.clientTxId = clientTxId;
    tx.upstreamTxId = upTxId;
    tx.qtype = qtype;
    tx.createdMs = now;
    tx.startUs = t0;
    tx.clientAddr = from;
    strncpy(tx.domain, domain, sizeof(tx.domain) - 1);
    tx.domain[sizeof(tx.domain) - 1] = '\0';

    buf[0] = (uint8_t)(upTxId >> 8);
    buf[1] = (uint8_t)(upTxId & 0xFF);

    struct sockaddr_in upAddr{};
    upAddr.sin_family = AF_INET;
    upAddr.sin_port = htons(53);
    if (inet_pton(AF_INET, cfg.upstream_dns1, &upAddr.sin_addr) != 1) {
        inet_pton(AF_INET, "223.5.5.5", &upAddr.sin_addr);
    }

    sendto(_upSock, buf, len, 0, (const struct sockaddr *)&upAddr, sizeof(upAddr));
    countAndUpdateInflight();

    if (bypass && m.blocked) {
        uint16_t dt = (uint16_t)min<int64_t>(65535, esp_timer_get_time() - t0);
        gState.recordQuery(clientIp, domain, qtype, ACT_BYPASS, m.category, dt);
    }
}

void DnsGuardServer::handleUpstreamPacket(uint8_t *buf, int len) {
    if (len < 12) return;
    uint16_t upTxId = ((uint16_t)buf[0] << 8) | buf[1];
    uint16_t slot = upTxId & 0x1FU;
    if (slot >= MAX_INFLIGHT) return;

    PendingTx &tx = _pool[slot];
    if (!tx.active || tx.upstreamTxId != upTxId) return;

    buf[0] = (uint8_t)(tx.clientTxId >> 8);
    buf[1] = (uint8_t)(tx.clientTxId & 0xFF);
    sendto(_listenSock, buf, len, 0, (const struct sockaddr *)&tx.clientAddr, sizeof(tx.clientAddr));

    uint8_t rcode = buf[3] & 0x0F;
    uint16_t ancount = ((uint16_t)buf[6] << 8) | buf[7];
    if (rcode == 0 && ancount > 0 && len <= 256) {
        gState.putDnsCache(tx.domain, tx.qtype, buf, (uint16_t)len, 120);
    }

    uint16_t dt = (uint16_t)min<int64_t>(65535, esp_timer_get_time() - tx.startUs);
    int8_t riskScore = -1;
    AiVerdict av;
    if (gState.getAiVerdict(tx.domain, av)) riskScore = (int8_t)av.risk;
    gState.recordQuery(tx.clientAddr.sin_addr.s_addr, tx.domain, tx.qtype, ACT_ALLOW, CAT_NONE, dt, riskScore);

    tx.active = false;
    countAndUpdateInflight();
}

void DnsGuardServer::sweepTimeouts() {
    uint32_t now = millis();
    bool changed = false;
    for (size_t i = 0; i < MAX_INFLIGHT; ++i) {
        if (_pool[i].active && (now - _pool[i].createdMs > UPSTREAM_TIMEOUT_MS)) {
            _pool[i].active = false;
            gState.incDnsTimeout();
            changed = true;
        }
    }
    if (changed) countAndUpdateInflight();
}
