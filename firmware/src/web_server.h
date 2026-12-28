#pragma once
#include <Arduino.h>
#include <esp_http_server.h>

class GuardWebServer {
public:
    bool begin();
    bool isRunning() const { return _server != nullptr; }

private:
    httpd_handle_t _server = nullptr;
};

extern GuardWebServer gWebServer;
