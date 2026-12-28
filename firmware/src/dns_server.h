#pragma once
#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <lwip/sockets.h>
#include <stdint.h>

class DnsGuardServer {
public:
    static constexpr size_t MAX_INFLIGHT = 32;
    static constexpr uint32_t UPSTREAM_TIMEOUT_MS = 2500;

    bool begin();
    TaskHandle_t taskHandle() const { return _task; }

private:
    struct PendingTx {
        bool active;
        uint16_t clientTxId;
        uint16_t upstreamTxId;
        uint16_t qtype;
        uint32_t createdMs;
        int64_t startUs;
        struct sockaddr_in clientAddr;
        char domain[96];
    };

    struct RecentScamAlert {
        char domain[96];
        uint32_t tsMs;
    };

    static void taskEntry(void *arg);
    void taskLoop();
    void handleClientPacket(uint8_t *buf, int len, const struct sockaddr_in &from);
    void handleUpstreamPacket(uint8_t *buf, int len);
    void sweepTimeouts();

    int parseQuestion(const uint8_t *pkt, int len, char *outDomain, size_t domCap, uint16_t &outQtype);
    int buildSyntheticReply(const uint8_t *req, int reqLen, int qEnd, uint16_t qtype,
                            uint32_t ipNetOrder, bool hasAnswer, uint32_t ttlSec,
                            uint8_t *out, size_t outCap);
    int buildErrorReply(const uint8_t *req, int reqLen, uint8_t rcode, uint8_t *out, size_t outCap);
    uint32_t selectBoardIpForClient(uint32_t clientIpNetOrder);
    bool shouldEmitScamAlert(const char *domain);
    void countAndUpdateInflight();

    int _listenSock = -1;
    int _upSock = -1;
    TaskHandle_t _task = nullptr;
    PendingTx _pool[MAX_INFLIGHT] = {};
    RecentScamAlert _recentAlerts[8] = {};
    uint16_t _txSeq = 1;
};

extern DnsGuardServer gDnsServer;
