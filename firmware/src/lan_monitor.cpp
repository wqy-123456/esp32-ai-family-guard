#include "lan_monitor.h"
#include "state_store.h"
#include "ai_analyzer.h"
#include <WiFi.h>
#include <esp_wifi.h>
#include <lwip/etharp.h>
#include <lwip/tcpip.h>

LanMonitor gLanMonitor;

bool LanMonitor::begin() {
    BaseType_t ok = xTaskCreatePinnedToCore(
        taskEntry, "lanTask", 4096, this, 2, &_task, 1);
    return ok == pdPASS;
}

void LanMonitor::taskEntry(void *arg) {
    static_cast<LanMonitor *>(arg)->taskLoop();
}

void LanMonitor::scanApStations() {
    wifi_sta_list_t staList{};
    if (esp_wifi_ap_get_sta_list(&staList) != ESP_OK) return;

    for (int i = 0; i < staList.num; ++i) {
        bool isNewUntrusted = false;
        gState.touchDeviceMac(0, staList.sta[i].mac, isNewUntrusted);
        if (isNewUntrusted) {
            String macStr = StateStore::macToStr(staList.sta[i].mac);
            String title = "发现新设备连入守护热点";
            String detail = "MAC " + macStr + " 刚刚连入家庭守护盒热点，若非家人设备请注意防蹭网";
            uint32_t id = gState.addAlert("warn", title.c_str(), detail.c_str(), macStr.c_str(), false);
            gAiAnalyzer.enqueueWebhook(id, title.c_str(), detail.c_str());
        }
    }
}

void LanMonitor::scanArpTable() {
    struct ArpSnap {
        uint32_t ip;
        uint8_t mac[6];
    };
    ArpSnap snaps[ARP_TABLE_SIZE];
    size_t count = 0;

    LOCK_TCPIP_CORE();
    for (size_t i = 0; i < ARP_TABLE_SIZE && count < ARP_TABLE_SIZE; ++i) {
        ip4_addr_t *ipaddr = nullptr;
        struct netif *netif = nullptr;
        struct eth_addr *eth = nullptr;
        if (etharp_get_entry(i, &ipaddr, &netif, &eth) == 1 && ipaddr && eth) {
            snaps[count].ip = ipaddr->addr;
            memcpy(snaps[count].mac, eth->addr, 6);
            count++;
        }
    }
    UNLOCK_TCPIP_CORE();

    uint32_t gwIp = (WiFi.status() == WL_CONNECTED) ? (uint32_t)WiFi.gatewayIP() : 0;

    for (size_t i = 0; i < count; ++i) {
        if (snaps[i].ip == 0 || snaps[i].ip == gwIp) continue;
        bool isNewUntrusted = false;
        gState.touchDeviceMac(snaps[i].ip, snaps[i].mac, isNewUntrusted);
        if (isNewUntrusted) {
            String ipStr = StateStore::ipToStr(snaps[i].ip);
            String macStr = StateStore::macToStr(snaps[i].mac);
            String title = "局域网新设备上线: " + ipStr;
            String detail = "检测到新设备 " + ipStr + " (" + macStr + ") 正在使用守护盒网络，可在管理页标记为家人可信设备";
            uint32_t id = gState.addAlert("info", title.c_str(), detail.c_str(), ipStr.c_str(), false);
            gAiAnalyzer.enqueueWebhook(id, title.c_str(), detail.c_str());
        }
    }
}

void LanMonitor::taskLoop() {
    vTaskDelay(pdMS_TO_TICKS(2000));
    for (;;) {
        scanApStations();
        scanArpTable();
        vTaskDelay(pdMS_TO_TICKS(5000));
    }
}
