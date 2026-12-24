/*
 * ESP32 OpsIoT REST API v1 Edge Node Example
 *
 * Pushes sensor telemetry to `/api/v1/iot/devices/{device_id}/telemetry` and
 * executes any `pendingCommands` returned by the gateway (e.g. turn_on / turn_off).
 *
 * Libraries required: ArduinoJson (v7+), WiFi, HTTPClient (built into ESP32 core).
 */

#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>

const char* WIFI_SSID     = "YOUR_WIFI_SSID";
const char* WIFI_PASSWORD = "YOUR_WIFI_PASSWORD";

const char* GATEWAY_URL   = "http://192.168.1.10:18180";
const char* API_KEY       = "replace_with_your_gateway_token";
const char* DEVICE_ID     = "esp32-desk-01";
const int   RELAY_PIN     = 2;  // Built-in LED or relay GPIO

bool relayOn = false;
unsigned long lastPushMs = 0;

void applyCommand(const char* action) {
  if (strcmp(action, "turn_on") == 0 || strcmp(action, "on") == 0) {
    relayOn = true;
  } else if (strcmp(action, "turn_off") == 0 || strcmp(action, "off") == 0) {
    relayOn = false;
  } else if (strcmp(action, "toggle") == 0) {
    relayOn = !relayOn;
  }
  digitalWrite(RELAY_PIN, relayOn ? HIGH : LOW);
  Serial.printf("[OpsIoT] Applied action=%s -> relayOn=%d\n", action, relayOn);
}

void pushTelemetry() {
  if (WiFi.status() != WL_CONNECTED) return;

  HTTPClient http;
  String url = String(GATEWAY_URL) + "/api/v1/iot/devices/" + DEVICE_ID + "/telemetry";
  http.begin(url);
  http.addHeader("Content-Type", "application/json");
  http.addHeader("X-API-Key", API_KEY);

  JsonDocument doc;
  doc["name"] = "ESP32 书桌节点";
  doc["type"] = "light";
  doc["room"] = "bedroom";
  doc["state"]["power"] = relayOn ? "on" : "off";

  // Replace with real DHT22 / SHT31 / INA219 sensor readings:
  doc["telemetry"]["temperature"]["value"] = 24.5;
  doc["telemetry"]["temperature"]["unit"]  = "°C";
  doc["telemetry"]["rssi"]["value"]        = WiFi.RSSI();
  doc["telemetry"]["rssi"]["unit"]         = "dBm";

  String payload;
  serializeJson(doc, payload);

  int code = http.POST(payload);
  if (code == 200) {
    JsonDocument resp;
    if (deserializeJson(resp, http.getString()) == DeserializationError::Ok) {
      for (JsonObject cmd : resp["pendingCommands"].as<JsonArray>()) {
        const char* action = cmd["action"] | "";
        if (strlen(action) > 0) applyCommand(action);
      }
    }
  } else {
    Serial.printf("[OpsIoT] Telemetry HTTP %d\n", code);
  }
  http.end();
}

void setup() {
  Serial.begin(115200);
  pinMode(RELAY_PIN, OUTPUT);
  digitalWrite(RELAY_PIN, LOW);

  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  while (WiFi.status() != WL_CONNECTED) {
    delay(400);
    Serial.print(".");
  }
  Serial.println("\n[OpsIoT] WiFi connected.");
}

void loop() {
  if (millis() - lastPushMs >= 5000) {
    lastPushMs = millis();
    pushTelemetry();
  }
}
