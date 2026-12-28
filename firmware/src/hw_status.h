#pragma once
#include <Arduino.h>
#include <stdint.h>

// Hardware indicator & task telemetry hooks implemented in main.cpp
void hwFlashScamAlert();
void hwSetAiBusy(bool busy);
void hwSetHotSwapping(bool swapping);

struct TaskWatermarks {
    uint32_t dnsStackFreeWords;
    uint32_t aiStackFreeWords;
    uint32_t lanStackFreeWords;
    uint32_t hwStackFreeWords;
};

TaskWatermarks hwGetTaskWatermarks();
