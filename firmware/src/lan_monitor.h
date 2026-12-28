#pragma once
#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

class LanMonitor {
public:
    bool begin();
    TaskHandle_t taskHandle() const { return _task; }

private:
    static void taskEntry(void *arg);
    void taskLoop();
    void scanApStations();
    void scanArpTable();

    TaskHandle_t _task = nullptr;
};

extern LanMonitor gLanMonitor;
