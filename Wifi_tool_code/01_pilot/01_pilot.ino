#include <WiFi.h>
#include <WebServer.h>
#include <HTTPClient.h> // --- NEW --- Library for making web requests

WebServer server(80);

const char* apSSID = "ESP32_Detector";
const char* apPass = "12345678";
const int LED_PIN = 2; // Built-in LED (usually GPIO 2)

// --- New Additions for Detector ---

// 1. A structure to hold network info AND analysis
struct WiFiNetwork {
  String ssid;
  int32_t rssi;
  wifi_auth_mode_t encryptionType;
  String encryptionStr;
  String bssidStr; // MAC address (crucial for evil twin detection)
  bool isSuspicious = false;
  String warningMessage = "";
};

// 2. Define the max networks we can analyze
const int MAX_NETWORKS = 30;

// ------------------------------------

// Utility: blink LED
void blinkLED(int times, int delayMs = 200) {
  for (int i = 0; i < times; i++) {
    digitalWrite(LED_PIN, HIGH);
    delay(delayMs);
    digitalWrite(LED_PIN, LOW);
    if (i != times - 1) delay(delayMs); // Don't delay after last blink
  }
}

// Escape HTML text
String htmlEscape(const String &s) {
  String r;
  for (char c : s) {
    if (c == '&') r += "&amp;";
    else if (c == '<') r += "&lt;";
    else if (c == '>') r += "&gt;";
    else if (c == '"') r += "&quot;";
    else r += c;
  }
  return r;
}

// --- NEW --- Function to test internet access
/**
 * NEW FUNCTION: testInternetAccess
 * Makes a simple GET request to example.com to prove the ESP32
 * has internet access. Results are printed to Serial Monitor.
 */
void testInternetAccess() {
  
  // Check if we are connected to a Wi-Fi network
  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("Testing internet connection...");
    
    HTTPClient http;

    // Start the request (using a simple HTTP site for this test)
    if (http.begin("http://example.com/")) {
      
      // Send the GET request
      int httpCode = http.GET();
      
      if (httpCode > 0) {
        // HTTP code will be 200 for a successful request
        Serial.printf("[HTTP] GET... code: %d\n", httpCode);

        if (httpCode == HTTP_CODE_OK) {
          String payload = http.getString();
          Serial.println("[HTTP] Received payload (first 150 chars):");
          Serial.println(payload.substring(0, 150));
          Serial.println("...");
          Serial.println("✅ Internet access is working!");
        }
      } else {
        Serial.printf("[HTTP] GET... failed, error: %s\n", http.errorToString(httpCode).c_str());
      }

      http.end(); // Free the resources
      
    } else {
      Serial.println("[HTTP] Unable to begin connection.");
    }
    
  } else {
    Serial.println("❌ Not connected to Wi-Fi. Cannot test internet.");
  }
}


/**
 * UPDATED FUNCTION: analyzeNetworks
 * This is the "brain" of the detector.
 * 1. Scans for networks.
 * 2. Populates the 'networks' array.
 * 3. Analyzes the array for threats (now includes "Other" types).
 * 4. Returns the number of networks found.
 */
int analyzeNetworks(WiFiNetwork networks[], int maxNetworks) {
  Serial.println("Scanning networks...");
  int n = WiFi.scanNetworks();
  Serial.printf("Scan done, %d networks found.\n", n);

  if (n > maxNetworks) n = maxNetworks; // Limit to our array size

  bool alertTriggered = false; // Flag to blink the LED

  // --- Step 1: Populate the list with scan data ---
  for (int i = 0; i < n; ++i) {
    networks[i].ssid = WiFi.SSID(i);
    networks[i].rssi = WiFi.RSSI(i);
    networks[i].encryptionType = WiFi.encryptionType(i);
    networks[i].bssidStr = WiFi.BSSIDstr(i); // Get the MAC address

    switch (networks[i].encryptionType) {
      case WIFI_AUTH_OPEN: networks[i].encryptionStr = "Open"; break;
      case WIFI_AUTH_WEP: networks[i].encryptionStr = "WEP"; break;
      case WIFI_AUTH_WPA_PSK: networks[i].encryptionStr = "WPA"; break;
      case WIFI_AUTH_WPA2_PSK: networks[i].encryptionStr = "WPA2"; break;
      case WIFI_AUTH_WPA_WPA2_PSK: networks[i].encryptionStr = "WPA/WPA2"; break;
      case WIFI_AUTH_WPA3_PSK: networks[i].encryptionStr = "WPA3"; break; // Added WPA3 for completeness
      default: networks[i].encryptionStr = "Other"; break;
    }
    // Reset flags for this scan
    networks[i].isSuspicious = false;
    networks[i].warningMessage = "";
  }

  // --- Step 2: Analyze the populated list ---
  for (int i = 0; i < n; ++i) {
    
    // Rule 1: Check for insecure encryption
    if (networks[i].encryptionType == WIFI_AUTH_OPEN) {
      networks[i].isSuspicious = true;
      networks[i].warningMessage = "⚠️ Unencrypted";
      alertTriggered = true;
    } else if (networks[i].encryptionType == WIFI_AUTH_WEP) {
      networks[i].isSuspicious = true;
      networks[i].warningMessage = "🚨 Weak (WEP)";
      alertTriggered = true;
      
    } else if (networks[i].encryptionType == WIFI_AUTH_WPA_PSK) {
      networks[i].isSuspicious = true;
      networks[i].warningMessage = "🚨 Weak (WPA1)";
      alertTriggered = true;
    } else if (networks[i].encryptionType == WIFI_AUTH_WPA_WPA2_PSK) {
      networks[i].isSuspicious = true;
      networks[i].warningMessage = "Weak (Mixed Mode)";
      // alertTriggered = true; // Uncomment this if you want the LED to blink
    } else if (networks[i].encryptionStr == "Other") {
      networks[i].isSuspicious = true;
      networks[i].warningMessage = "❓ Unknown Method";
      alertTriggered = true;
    }


    // Rule 2: Check for "Evil Twins" (Duplicate SSIDs)
    for (int j = i + 1; j < n; ++j) {
      
      if (networks[i].ssid == networks[j].ssid && networks[i].bssidStr != networks[j].bssidStr) {
        
        networks[i].isSuspicious = true;
        networks[j].isSuspicious = true;
        alertTriggered = true;

        bool i_is_open = (networks[i].encryptionType == WIFI_AUTH_OPEN);
        bool j_is_open = (networks[j].encryptionType == WIFI_AUTH_OPEN);

        if (i_is_open && !j_is_open) {
          networks[i].warningMessage = "🚨🚨 EVIL TWIN (Unsecured)";
          networks[j].warningMessage = "Impersonated Network?";
        } else if (!i_is_open && j_is_open) {
          networks[j].warningMessage = "🚨🚨 EVIL TWIN (Unsecured)";
          networks[i].warningMessage = "Impersonated Network?";
        } else {
          networks[i].warningMessage = "🚨 EVIL TWIN (Duplicate)";
          networks[j].warningMessage = "🚨 EVIL TWIN (Duplicate)";
        }
      }
    }
  }
  
  WiFi.scanDelete(); // Clear scan results from memory

  // --- Step 3: Trigger physical alert if needed ---
  if (alertTriggered) {
    Serial.println("ALERT! Suspicious networks detected.");
    blinkLED(5, 100); // 5 fast blinks
  }

  return n; // Return the number of networks we processed
}


/**
 * MODIFIED FUNCTION: buildWiFiTable
 */
String buildWiFiTable(WiFiNetwork networks[], int n) {
  String table = "<table><tr><th>#</th><th>SSID</th><th>Signal</th><th>Encryption</th><th>Warning</th></tr>";
  if (n == 0) {
    table += "<tr><td colspan='5'>No Networks Found</td></tr>";
  }

  for (int i = 0; i < n; ++i) {
    String ssid = htmlEscape(networks[i].ssid);
    
    String trClass = "";
    if (networks[i].isSuspicious) {
      trClass = " class='suspicious'";
    }

    table += "<tr" + trClass + " onclick=\"pickSSID('" + ssid + "')\"><td>" + String(i + 1) + "</td><td>" +
             ssid + "</td><td>" + String(networks[i].rssi) + " dBm</td><td>" +
             networks[i].encryptionStr + "</td><td>" + networks[i].warningMessage + "</td></tr>";
  }
  table += "</table>";
  return table;
}

// Main page generator (changes based on connection state)
String buildMainPage() {
  bool connected = (WiFi.status() == WL_CONNECTED);

  // --- Step 1: Analyze networks BEFORE building the page ---
  WiFiNetwork networkList[MAX_NETWORKS];
  int networkCount = analyzeNetworks(networkList, MAX_NETWORKS);
  
  // --- Step 2: Build the HTML ---
  String html = R"rawliteral(
  <!doctype html><html><head>
  <meta charset="utf-8"><title>ESP32 Wi-Fi Detector</title>
  <style>
    body{font-family:Arial;background:#f5f5ff;text-align:center;}
    h1{margin:14px;}
    table{margin:auto;border-collapse:collapse;width:95%;max-width:800px;background:#fff;box-shadow:0 0 6px rgba(0,0,0,0.1);}
    th,td{padding:8px 10px;border-bottom:1px solid #eee;text-align:left;font-size:14px;}
    th{background:#1976d2;color:#fff;}
    tr:hover{background:#e3f2fd;cursor:pointer;}
    
    /* New style for suspicious rows */
    tr.suspicious{background:#ffebee;color:#c62828;font-weight:bold;}
    tr.suspicious:hover{background:#ffcdd2;}

    .card{margin:14px auto;width:95%;max-width:800px;background:#fff;padding:12px;box-shadow:0 0 6px rgba(0,0,0,0.06);}
    input{width:100%;box-sizing:border-box;padding:8px;margin-bottom:8px;border:1px solid #ccc;border-radius:4px;}
    .btn{padding:8px 14px;background:#1976d2;color:#fff;border:none;border-radius:5px;cursor:pointer;text-decoration:none;font-size:14px;margin:2px;}
  </style>
  </head><body>
  <h1>ESP32 Wi-Fi Detector</h1>
  )rawliteral";

  if (!connected) {
    // Not connected → show SSID form + scan table
    html += R"rawliteral(
      <div class="card">
        <form method="POST" action="/connect">
          <input id="ssid" name="ssid" placeholder="Click SSID below or enter manually" required>
          <input id="pass" name="pass" type="password" placeholder="Password (leave blank for open)">
          <button class="btn" type="submit">Connect</button>
        </form>
      </div>
      <h2>Nearby Networks</h2>
    )rawliteral";
    
    html += buildWiFiTable(networkList, networkCount);
    
    html += R"rawliteral(
      <a href="/" class="btn" style="margin:15px;">Refresh Scan</a>
      <script>function pickSSID(s){document.getElementById('ssid').value=s;}</script>
    )rawliteral";
  } else {
    // Connected → show current network info + nearby networks
    html += "<div class='card'><h3>Connected Network</h3>";
    html += "<p><b>SSID:</b> " + htmlEscape(WiFi.SSID()) + "<br>";
    html += "<b>Signal:</b> " + String(WiFi.RSSI()) + " dBm<br>";
    html += "<b>IP:</b> " + WiFi.localIP().toString() + "</p>";
    html += "<a href='/disconnect' class='btn' style='background:#c62828;'>Disconnect</a>";
    
    // --- MODIFIED --- Added the new Test Internet button
    html += " <a href='/testinternet' target='_blank' class='btn' style='background:#00695c;'>Test Internet</a>";
    
    html += "</div>"; // End of card

    html += "<h3>Nearby Networks</h3>";
    
    html += buildWiFiTable(networkList, networkCount);
    
    html += "<a href='/' class='btn' style='margin:15px;'>Refresh Scan</a>";
  }

  html += "</body></html>";
  return html;
}

// Serve the main page
void handleRoot() {
  server.send(200, "text/html", buildMainPage());
}

// Handle Wi-Fi connection
void handleConnect() {
  String ssid = server.arg("ssid");
  String pass = server.arg("pass");
  ssid.trim(); pass.trim();

  Serial.println("📶 Attempting connection...");
  Serial.println("Target SSID: " + ssid);
  if (pass.length()) Serial.println("🔐 Password entered"); else Serial.println("⚠️ Open network");

  server.send(200, "text/html", "<html><body style='font-family:Arial;text-align:center;'><h2>Connecting to " + htmlEscape(ssid) +
                 "...</h2><p>This may take up to 12 seconds.</p><meta http-equiv='refresh' content='2;url=/'><a href='/'>Back to Manager</a></body></html>");

  WiFi.mode(WIFI_AP_STA); // Stay in AP mode while trying to connect
  WiFi.begin(ssid.c_str(), pass.c_str());

  unsigned long start = millis();
  bool connected = false;
  while (millis() - start < 12000) { // 12-second timeout
    if (WiFi.status() == WL_CONNECTED) { connected = true; break; }
    delay(1000);
    Serial.print(".");
  }
  Serial.println();

  if (connected) {
    Serial.println("✅ Connected successfully!");
    Serial.print("IP: "); Serial.println(WiFi.localIP());
    blinkLED(3, 150);
    
    // --- NEW --- Run a test automatically right after connecting
    testInternetAccess(); 
    
  } else {
    Serial.println("❌ Connection failed or timed out");
    WiFi.mode(WIFI_AP); // Failed, so drop back to AP-only mode
    blinkLED(2, 500); // Slow blink for failure
  }
  
  // The meta-refresh in the HTML response handles the redirect.
}

// Handle disconnect
void handleDisconnect() {
  Serial.println("🔌 Disconnecting...");
  WiFi.disconnect(true);
  WiFi.mode(WIFI_AP); // Go back to AP-only mode
  blinkLED(3, 150);
  server.sendHeader("Location", "/");
  server.send(302, "text/plain", "");
}

// Setup
void setup() {
  Serial.begin(115200);
  delay(1000);
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);

  Serial.println("🚀 Starting Wi-Fi Detector...");
  WiFi.mode(WIFI_AP);
  WiFi.softAP(apSSID, apPass);
  Serial.print("📡 AP: "); Serial.println(apSSID);
  Serial.print("🌐 AP IP: "); Serial.println(WiFi.softAPIP());

  server.on("/", handleRoot);
  server.on("/connect", HTTP_POST, handleConnect);
  server.on("/disconnect", HTTP_GET, handleDisconnect);
  
  // --- NEW --- Add the route for the test internet button
  server.on("/testinternet", HTTP_GET, []() {
    // Send a simple response to the browser first
    server.send(200, "text/plain", "Running internet test... Check Serial Monitor for results.");
    // Run the actual test function (results go to Serial)
    testInternetAccess(); 
  });
  
  server.begin();

  Serial.println("🌍 HTTP server started");
  blinkLED(2, 100); // Signal that setup is complete
}

// Loop
void loop() {
  server.handleClient();
  delay(2); // Small delay for stability
}