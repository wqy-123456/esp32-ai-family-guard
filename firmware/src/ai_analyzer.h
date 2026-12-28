#pragma once
#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/task.h>
#include "state_store.h"

struct AiJob {
    char domain[96];
    uint32_t clientIp;
    bool manual;
};

struct WebhookJob {
    uint32_t alertId;
    char title[64];
    char body[240];
};

class AiAnalyzer {
public:
    bool begin();

    // Fast heuristic pre-filter (called in DNS Core 1 path, zero network I/O)
    static bool isSuspiciousDomain(const char *domain);

    // Non-blocking enqueue for background Core 0 AI evaluation
    bool enqueue(const char *domain, uint32_t clientIp, bool manual = false);

    // Synchronous evaluation for manual Web UI testing (runs on Core 0 HTTP or waits for AI task)
    bool analyzeSync(const char *domain, AiVerdict &outVerdict, String &outError);

    // Enqueue webhook push for any alert (scam block, AI high risk, unknown LAN device)
    bool enqueueWebhook(uint32_t alertId, const char *title, const char *body);

    // Direct webhook test
    bool sendWebhookNow(const char *url, const char *title, const char *body, int &outHttpCode);

    TaskHandle_t taskHandle() const { return _task; }
    uint32_t queueDepth() const;

private:
    static void taskEntry(void *arg);
    void taskLoop();
    bool evaluateWithQwen(const char *domain, AiVerdict &outVerdict, String &outError);
    void applyVerdict(const AiVerdict &v, uint32_t clientIp, bool manual);

    QueueHandle_t _aiQueue = nullptr;
    QueueHandle_t _whQueue = nullptr;
    SemaphoreHandle_t _httpMtx = nullptr;
    TaskHandle_t _task = nullptr;
};

extern AiAnalyzer gAiAnalyzer;
