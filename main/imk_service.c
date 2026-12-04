#include "imk_service.h"

#include <string.h>

#include "esp_bt.h"
#include "esp_bt_main.h"
#include "esp_gap_ble_api.h"
#include "esp_gatts_api.h"
#include "esp_gatt_common_api.h"
#include "esp_log.h"
#include "esp_timer.h"

#include "imk_proto.h"
#include "imk_crypto.h"
#include "fingerprint.h"

static const char *TAG = "imk_service";

#define DEVICE_NAME "immurok-tt"
#define APPEARANCE_KEYBOARD 0x03C1

// Custom immurok service/char UUIDs in Bluedroid little-endian order.
static const uint8_t UUID_SVC[16] = {
  0xd9, 0x95, 0x65, 0xbe, 0xea, 0xe4, 0xfe, 0xb9,
  0xf9, 0x48, 0x68, 0x76, 0x19, 0x99, 0x52, 0x45};
static const uint8_t UUID_CMD[16] = {
  0xe1, 0x86, 0x81, 0x77, 0x4e, 0x8d, 0x77, 0x8b,
  0x2c, 0x4b, 0x92, 0x39, 0x1f, 0x7e, 0x53, 0x8a};
static const uint8_t UUID_RESP[16] = {
  0x89, 0xe2, 0x28, 0x60, 0x48, 0x70, 0xfc, 0xb3,
  0xd1, 0x44, 0xf6, 0x8c, 0x0d, 0x66, 0xa1, 0x76};

static const uint16_t primary_service_uuid = ESP_GATT_UUID_PRI_SERVICE;
static const uint16_t char_decl_uuid = ESP_GATT_UUID_CHAR_DECLARE;
static const uint16_t cccd_uuid = ESP_GATT_UUID_CHAR_CLIENT_CONFIG;
static const uint16_t rpt_ref_uuid = ESP_GATT_UUID_RPT_REF_DESCR;
static const uint16_t devinfo_svc_uuid = ESP_GATT_UUID_DEVICE_INFO_SVC;
static const uint16_t pnp_uuid = ESP_GATT_UUID_PNP_ID;
static const uint16_t bat_svc_uuid = ESP_GATT_UUID_BATTERY_SERVICE_SVC;
static const uint16_t bat_level_uuid = ESP_GATT_UUID_BATTERY_LEVEL;
static const uint16_t hid_svc_uuid = ESP_GATT_UUID_HID_SVC;
static const uint16_t hid_info_uuid = ESP_GATT_UUID_HID_INFORMATION;
static const uint16_t hid_ctrl_uuid = ESP_GATT_UUID_HID_CONTROL_POINT;
static const uint16_t hid_report_map_uuid = ESP_GATT_UUID_HID_REPORT_MAP;
static const uint16_t hid_report_uuid = ESP_GATT_UUID_HID_REPORT;
static const uint16_t hid_proto_uuid = ESP_GATT_UUID_HID_PROTO_MODE;

static const uint8_t prop_read = ESP_GATT_CHAR_PROP_BIT_READ;
static const uint8_t prop_write = ESP_GATT_CHAR_PROP_BIT_WRITE;
static const uint8_t prop_write_nr = ESP_GATT_CHAR_PROP_BIT_WRITE_NR;
static const uint8_t prop_read_write_nr = ESP_GATT_CHAR_PROP_BIT_READ | ESP_GATT_CHAR_PROP_BIT_WRITE_NR;
static const uint8_t prop_read_notify = ESP_GATT_CHAR_PROP_BIT_READ | ESP_GATT_CHAR_PROP_BIT_NOTIFY;

static const uint8_t hid_report_map[] = {
  0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01,
  0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02,
  0x95, 0x01, 0x75, 0x08, 0x81, 0x03,
  0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00,
  0xC0};
static const uint8_t hid_info_val[4] = {0x11, 0x01, 0x00, 0x02};
static uint8_t hid_ctrl_val[1] = {0};
static uint8_t hid_proto_val[1] = {0x01};
static uint8_t hid_report_val[8] = {0};
static uint8_t hid_report_cccd[2] = {0, 0};
static const uint8_t hid_report_ref[2] = {0x01, 0x01};
static const uint8_t pnp_val[7] = {0x02, 0x3a, 0x30, 0x01, 0x40, 0x00, 0x01};
static uint8_t bat_level_val[1] = {100};
static uint8_t bat_cccd[2] = {0, 0};
static uint8_t cccd_val[2] = {0, 0};
static uint8_t resp_val[1] = {0};

#define ENC_R ESP_GATT_PERM_READ_ENCRYPTED
#define ENC_W ESP_GATT_PERM_WRITE_ENCRYPTED
#define RW   (ESP_GATT_PERM_READ | ESP_GATT_PERM_WRITE)

// One service per attribute table (Bluedroid restriction), created in sequence.
enum { D_SVC, D_PNP_CHAR, D_PNP_VAL, D_NB };
static const esp_gatts_attr_db_t db_dev[D_NB] = {
  [D_SVC]      = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&primary_service_uuid, ESP_GATT_PERM_READ, 2, 2, (uint8_t *)&devinfo_svc_uuid}},
  [D_PNP_CHAR] = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&char_decl_uuid, ESP_GATT_PERM_READ, 1, 1, (uint8_t *)&prop_read}},
  [D_PNP_VAL]  = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&pnp_uuid, ESP_GATT_PERM_READ, sizeof(pnp_val), sizeof(pnp_val), (uint8_t *)pnp_val}},
};

enum { B_SVC, B_CHAR, B_VAL, B_CCCD, B_NB };
static const esp_gatts_attr_db_t db_bat[B_NB] = {
  [B_SVC]  = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&primary_service_uuid, ESP_GATT_PERM_READ, 2, 2, (uint8_t *)&bat_svc_uuid}},
  [B_CHAR] = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&char_decl_uuid, ESP_GATT_PERM_READ, 1, 1, (uint8_t *)&prop_read_notify}},
  [B_VAL]  = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&bat_level_uuid, ESP_GATT_PERM_READ, 1, 1, bat_level_val}},
  [B_CCCD] = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&cccd_uuid, RW, 2, 2, bat_cccd}},
};

enum { H_SVC, H_INFO_CHAR, H_INFO_VAL, H_CTRL_CHAR, H_CTRL_VAL, H_PROTO_CHAR, H_PROTO_VAL,
       H_MAP_CHAR, H_MAP_VAL, H_RPT_CHAR, H_RPT_VAL, H_RPT_CCCD, H_RPT_REF, H_NB };
static const esp_gatts_attr_db_t db_hid[H_NB] = {
  [H_SVC]        = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&primary_service_uuid, ESP_GATT_PERM_READ, 2, 2, (uint8_t *)&hid_svc_uuid}},
  [H_INFO_CHAR]  = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&char_decl_uuid, ESP_GATT_PERM_READ, 1, 1, (uint8_t *)&prop_read}},
  [H_INFO_VAL]   = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&hid_info_uuid, ESP_GATT_PERM_READ, sizeof(hid_info_val), sizeof(hid_info_val), (uint8_t *)hid_info_val}},
  [H_CTRL_CHAR]  = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&char_decl_uuid, ESP_GATT_PERM_READ, 1, 1, (uint8_t *)&prop_write_nr}},
  [H_CTRL_VAL]   = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&hid_ctrl_uuid, ESP_GATT_PERM_WRITE, 1, 1, hid_ctrl_val}},
  [H_PROTO_CHAR] = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&char_decl_uuid, ESP_GATT_PERM_READ, 1, 1, (uint8_t *)&prop_read_write_nr}},
  [H_PROTO_VAL]  = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&hid_proto_uuid, RW, 1, 1, hid_proto_val}},
  [H_MAP_CHAR]   = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&char_decl_uuid, ESP_GATT_PERM_READ, 1, 1, (uint8_t *)&prop_read}},
  [H_MAP_VAL]    = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&hid_report_map_uuid, ENC_R, sizeof(hid_report_map), sizeof(hid_report_map), (uint8_t *)hid_report_map}},
  [H_RPT_CHAR]   = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&char_decl_uuid, ESP_GATT_PERM_READ, 1, 1, (uint8_t *)&prop_read_notify}},
  [H_RPT_VAL]    = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&hid_report_uuid, ENC_R, sizeof(hid_report_val), sizeof(hid_report_val), hid_report_val}},
  [H_RPT_CCCD]   = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&cccd_uuid, RW, 2, 2, hid_report_cccd}},
  [H_RPT_REF]    = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&rpt_ref_uuid, ESP_GATT_PERM_READ, sizeof(hid_report_ref), sizeof(hid_report_ref), (uint8_t *)hid_report_ref}},
};

enum { C_SVC, C_CMD_CHAR, C_CMD_VAL, C_RESP_CHAR, C_RESP_VAL, C_RESP_CCCD, C_NB };
static const esp_gatts_attr_db_t db_cust[C_NB] = {
  [C_SVC]       = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&primary_service_uuid, ESP_GATT_PERM_READ, sizeof(UUID_SVC), sizeof(UUID_SVC), (uint8_t *)UUID_SVC}},
  [C_CMD_CHAR]  = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&char_decl_uuid, ESP_GATT_PERM_READ, 1, 1, (uint8_t *)&prop_write}},
  [C_CMD_VAL]   = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_128, (uint8_t *)UUID_CMD, ENC_W, 64, 0, NULL}},
  [C_RESP_CHAR] = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&char_decl_uuid, ESP_GATT_PERM_READ, 1, 1, (uint8_t *)&prop_read_notify}},
  [C_RESP_VAL]  = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_128, (uint8_t *)UUID_RESP, ENC_R, 64, sizeof(resp_val), resp_val}},
  [C_RESP_CCCD] = {{ESP_GATT_AUTO_RSP}, {ESP_UUID_LEN_16, (uint8_t *)&cccd_uuid, RW, 2, 2, cccd_val}},
};

// Handles we need after creation.
static uint16_t h_cmd_val, h_resp_val, h_resp_cccd;

static esp_gatt_if_t s_gatts_if = ESP_GATT_IF_NONE;
static uint16_t s_conn_id;

// Link-layer parameters as ACTUALLY negotiated, reported by the controller on
// every conn-param update. Distinct from what conn_param_timer_cb *requests* —
// the central is free to grant something else, which is exactly why the app
// added GET_CONN_PARAMS (0x03): it wants the effective values, not our wishes.
static uint16_t s_ll_interval, s_ll_latency, s_ll_timeout;

static bool s_connected;
static bool s_notify_enabled;
static int s_stage;  // which service table is being created
static uint8_t s_peer_bda[6];
static esp_timer_handle_t s_conn_param_timer;

// Slave latency lets a peripheral SKIP connection events to save power. This
// device is USB-powered and never sleeps — it drives a UART sensor and an RGB
// ring continuously — so latency buys it nothing, while costing a great deal
// of link margin: at latency 29 and a 50ms interval the link can go 1.5s
// between events against a 6s supervision timeout, i.e. ~4 events of slack.
// macOS tolerates that; other stacks are less forgiving, and a drop shows up
// as a connect/disconnect loop roughly every 30s (when this timer fires).
// Set to 29 to restore immurok's original recipe if ever needed.
#define IMK_CONN_LATENCY 0

// Deferred connection parameters (30/50ms, 6s supervision), requested ~30s
// after connect so host service discovery is long done.
static void conn_param_timer_cb(void *arg) {
  (void)arg;
  if (!s_connected) return;
  esp_ble_conn_update_params_t cp = {.min_int = 24, .max_int = 40,
                                     .latency = IMK_CONN_LATENCY, .timeout = 600};
  memcpy(cp.bda, s_peer_bda, sizeof(cp.bda));
  esp_ble_gap_update_conn_params(&cp);
  ESP_LOGI(TAG, "requested conn params: interval 30-50ms latency %d timeout 6s",
           IMK_CONN_LATENCY);
}

// Advertise flags + name + keyboard appearance + the HID service UUID so macOS
// lists it as a keyboard. Bluedroid requires service UUIDs in 128-bit form
// (service_uuid_len must be a multiple of 16) and compresses SIG-base UUIDs to
// 16-bit in the actual packet — a 2-byte UUID here makes config_adv_data fail
// with INVALID_ARG and advertising never starts.
static const uint8_t hid_adv_uuid128[16] = {
  0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
  0x00, 0x10, 0x00, 0x00, 0x12, 0x18, 0x00, 0x00};
static esp_ble_adv_data_t adv_data = {
  .set_scan_rsp = false, .include_name = true, .include_txpower = false,
  .appearance = APPEARANCE_KEYBOARD,
  .service_uuid_len = sizeof(hid_adv_uuid128),
  .p_service_uuid = (uint8_t *)hid_adv_uuid128,
  .flag = (ESP_BLE_ADV_FLAG_GEN_DISC | ESP_BLE_ADV_FLAG_BREDR_NOT_SPT),
};
// Host switch: after the switch finger matches, disconnect and advertise
// whitelist-only toward the target host for a window, so the previous host
// can't instantly re-grab the connection. Falls back to open advertising.
static bool s_switch_pending;
static esp_bd_addr_t s_switch_addr;
static esp_ble_addr_type_t s_switch_atype;
static esp_timer_handle_t s_switch_timer;

static esp_ble_adv_params_t adv_params = {
  .adv_int_min = 0x20, .adv_int_max = 0x40, .adv_type = ADV_TYPE_IND,
  .own_addr_type = BLE_ADDR_TYPE_PUBLIC, .channel_map = ADV_CHNL_ALL,
  .adv_filter_policy = ADV_FILTER_ALLOW_SCAN_ANY_CON_ANY,
};

// ---- Stage A proximity probe: passive survey of nearby advertisers -------
// Duty cycle is deliberately gentle (30ms window / 100ms interval = 30%): the
// connection runs at latency 29 / 6s supervision, which leaves only ~4
// connection events of margin, and starving the radio has caused reason-0x8
// disconnects on this project before. Duplicate filtering is DISABLED so we
// see every advertisement and can measure the ring's actual cadence — the
// controller's dup cache never refreshes (CONFIG_BT_CTRL_DUPL_SCAN_CACHE_
// REFRESH_PERIOD=0), so leaving it on would report each device exactly once.
// Filter policy is ALLOW_ALL and matching happens in software, because the
// controller whitelist is shared with the host-switch advertising logic.
static esp_ble_scan_params_t scan_params = {
  .scan_type = BLE_SCAN_TYPE_PASSIVE,  // overridden per-probe; passive is the
                                       // gentler default (no scan requests)
  .own_addr_type = BLE_ADDR_TYPE_PUBLIC,
  .scan_filter_policy = BLE_SCAN_FILTER_ALLOW_ALL,
  .scan_interval = 0x00A0,             // 100 ms
  .scan_window   = 0x0030,             // 30 ms
  .scan_duplicate = BLE_SCAN_DUPLICATE_DISABLE,
};

#define SCAN_MAX_DEVICES 48
typedef struct {
  esp_bd_addr_t bda;
  uint8_t atype;
  char name[26];
  uint16_t packets;
  int8_t rssi_last;
  int8_t rssi_best;
  int64_t first_us;
  int64_t last_us;
} scan_entry_t;

static scan_entry_t s_scan[SCAN_MAX_DEVICES];
static volatile int s_scan_n;
static volatile bool s_scanning;

// Runs on the BTC task (3 KB stack) — keep it allocation-free and quiet; all
// reporting happens later from the console task.
// `ble_adv` holds the advertising payload immediately followed by the
// scan-response payload. They must be parsed as two separate buffers — passing
// the summed length to one call can straddle the boundary and mis-read a
// length byte, which would silently hide the very name we are looking for.
static uint8_t *scan_find_name(esp_ble_gap_cb_param_t *param, uint8_t *nlen) {
  uint8_t *adv = param->scan_rst.ble_adv;
  uint8_t alen = param->scan_rst.adv_data_len;
  uint8_t slen = param->scan_rst.scan_rsp_len;
  uint8_t *n = NULL;
  const esp_ble_adv_data_type types[2] = {ESP_BLE_AD_TYPE_NAME_CMPL,
                                          ESP_BLE_AD_TYPE_NAME_SHORT};
  for (int t = 0; t < 2; t++) {
    *nlen = 0;
    n = esp_ble_resolve_adv_data_by_type(adv, alen, types[t], nlen);
    if (n && *nlen) return n;
  }
  for (int t = 0; t < 2 && slen; t++) {
    *nlen = 0;
    n = esp_ble_resolve_adv_data_by_type(adv + alen, slen, types[t], nlen);
    if (n && *nlen) return n;
  }
  *nlen = 0;
  return NULL;
}

static void scan_record(esp_ble_gap_cb_param_t *param) {
  uint8_t nlen = 0;
  uint8_t *nm = scan_find_name(param, &nlen);

  for (int i = 0; i < s_scan_n; i++) {
    if (memcmp(s_scan[i].bda, param->scan_rst.bda, 6) == 0) {
      s_scan[i].packets++;
      s_scan[i].rssi_last = param->scan_rst.rssi;
      if (param->scan_rst.rssi > s_scan[i].rssi_best) s_scan[i].rssi_best = param->scan_rst.rssi;
      s_scan[i].last_us = esp_timer_get_time();
      if (s_scan[i].name[0] == 0 && nm && nlen) {   // name may arrive later
        size_t c = nlen < sizeof(s_scan[i].name) - 1 ? nlen : sizeof(s_scan[i].name) - 1;
        memcpy(s_scan[i].name, nm, c);
        s_scan[i].name[c] = 0;
      }
      return;
    }
  }
  if (s_scan_n >= SCAN_MAX_DEVICES) return;
  scan_entry_t *e = &s_scan[s_scan_n];
  memcpy(e->bda, param->scan_rst.bda, 6);
  e->atype = param->scan_rst.ble_addr_type;
  e->packets = 1;
  e->rssi_last = e->rssi_best = param->scan_rst.rssi;
  e->first_us = e->last_us = esp_timer_get_time();
  e->name[0] = 0;
  if (nm && nlen) {
    size_t c = nlen < sizeof(e->name) - 1 ? nlen : sizeof(e->name) - 1;
    memcpy(e->name, nm, c);
    e->name[c] = 0;
  }
  s_scan_n++;
}

static void switch_window_end(void *arg) {
  (void)arg;
  if (!s_switch_pending) return;
  s_switch_pending = false;
  esp_ble_gap_update_whitelist(false, s_switch_addr, s_switch_atype);
  adv_params.adv_filter_policy = ADV_FILTER_ALLOW_SCAN_ANY_CON_ANY;
  if (!s_connected) {
    // Re-open advertising to everyone (target host didn't show up).
    esp_ble_gap_stop_advertising();
    esp_ble_gap_start_advertising(&adv_params);
  }
  // The switch is over: release the LED hold and show real connection state.
  fingerprint_led_lock(false);
  fingerprint_led_idle();
  ESP_LOGW(TAG, "host switch window expired; open advertising");
}

void imk_service_switch_host(const uint8_t addr[6], uint8_t atype) {
  memcpy(s_switch_addr, addr, sizeof(esp_bd_addr_t));
  s_switch_atype = (esp_ble_addr_type_t)atype;
  s_switch_pending = true;
  if (!s_switch_timer) {
    const esp_timer_create_args_t args = {.callback = switch_window_end, .name = "imk_switch"};
    esp_timer_create(&args, &s_switch_timer);
  }
  esp_timer_stop(s_switch_timer);
  esp_timer_start_once(s_switch_timer, 30 * 1000 * 1000);
  esp_ble_gap_update_whitelist(true, s_switch_addr, s_switch_atype);
  ESP_LOGI(TAG, "switching host: directed advertising for 30s");
  if (s_connected) {
    esp_ble_gatts_close(s_gatts_if, s_conn_id);  // disconnect path re-advertises
  } else {
    esp_ble_gap_stop_advertising();
    adv_params.adv_filter_policy = ADV_FILTER_ALLOW_SCAN_ANY_CON_WLST;
    esp_ble_gap_start_advertising(&adv_params);
  }
}

// Stage A probe: survey nearby BLE advertisers for `seconds`, then print what
// was seen. Blocks the caller (intended for the USB console task, never the
// BLE callback). Reports packet counts and mean advertising gap so the ring's
// cadence can be compared against any proposed absence timeout.
void imk_service_scan_dump(uint32_t seconds, bool active) {
  s_scan_n = 0;
  memset(s_scan, 0, sizeof(s_scan));
  // Passive hears only advertising packets; active also solicits scan
  // responses, where a device may hide its name — at the cost of transmitting.
  scan_params.scan_type = active ? BLE_SCAN_TYPE_ACTIVE : BLE_SCAN_TYPE_PASSIVE;
  s_scanning = true;
  esp_err_t rc = esp_ble_gap_set_scan_params(&scan_params);
  if (rc != ESP_OK) {
    s_scanning = false;
    ESP_LOGE(TAG, "set_scan_params failed: %s", esp_err_to_name(rc));
    return;
  }
  ESP_LOGW(TAG, "scanning %lus (%s) — wear the ring and stay put…",
           (unsigned long)seconds, active ? "active" : "passive");
  vTaskDelay(pdMS_TO_TICKS(seconds * 1000));
  s_scanning = false;
  esp_ble_gap_stop_scanning();
  vTaskDelay(pdMS_TO_TICKS(200));

  int n = s_scan_n;
  ESP_LOGW(TAG, "---- %d device(s) seen in %lus ----", n, (unsigned long)seconds);
  for (int i = 0; i < n; i++) {
    scan_entry_t *e = &s_scan[i];
    int64_t span_ms = (e->last_us - e->first_us) / 1000;
    int gap_ms = (e->packets > 1) ? (int)(span_ms / (e->packets - 1)) : -1;
    ESP_LOGW(TAG,
             "%02x:%02x:%02x:%02x:%02x:%02x type=%u rssi=%d/%d pkts=%u gap=%dms %s%s",
             e->bda[0], e->bda[1], e->bda[2], e->bda[3], e->bda[4], e->bda[5],
             e->atype, e->rssi_last, e->rssi_best, e->packets, gap_ms,
             e->name[0] ? e->name : "(no name)",
             (strncmp(e->name, "UH_", 3) == 0) ? "   <<< ULTRAHUMAN RING" : "");
  }
  if (n >= SCAN_MAX_DEVICES) ESP_LOGW(TAG, "(device table full — some were dropped)");
  ESP_LOGW(TAG, "---- end of scan ----");
}

// Outbound retry queue. A notification can be refused when the controller's
// buffers are full — typically when the sensor is touched while a command is
// in flight. Dropping it silently leaves the app waiting out its 5s timeout
// for a command the device already executed, so hold refused frames and retry
// them. Mirrors the fix in immurok firmware 1.9.0.
#define TXQ_SLOTS     6
#define TXQ_FRAME_MAX 72    // largest frame we emit is 64B (keystore read)
#define TXQ_RETRY_MS  2500  // give up after this long, as upstream does

typedef struct {
  uint8_t   data[TXQ_FRAME_MAX];
  uint8_t   len;
  TickType_t queued;
} tx_frame_t;

static tx_frame_t s_txq[TXQ_SLOTS];
static uint8_t s_txq_head, s_txq_count;
static bool s_congested;

// Hand one frame to the stack. True if the controller accepted it.
static bool tx_try(const uint8_t *data, size_t len) {
  return esp_ble_gatts_send_indicate(s_gatts_if, s_conn_id, h_resp_val,
                                     len, (uint8_t *)data, false) == ESP_OK;
}

static void tx_enqueue(const uint8_t *data, size_t len) {
  if (len > TXQ_FRAME_MAX) {
    ESP_LOGE(TAG, "tx frame too long to queue (%u B) — dropped", (unsigned)len);
    return;
  }
  if (s_txq_count == TXQ_SLOTS) {
    // Queue full: drop the oldest. It has waited longest and the app has most
    // likely already timed out on it.
    ESP_LOGW(TAG, "tx queue full — dropping oldest frame");
    s_txq_head = (s_txq_head + 1) % TXQ_SLOTS;
    s_txq_count--;
  }
  tx_frame_t *f = &s_txq[(s_txq_head + s_txq_count) % TXQ_SLOTS];
  memcpy(f->data, data, len);
  f->len = (uint8_t)len;
  f->queued = xTaskGetTickCount();
  s_txq_count++;
}

void imk_service_respond(const uint8_t *data, size_t len) {
  if (!s_connected || !s_notify_enabled || s_gatts_if == ESP_GATT_IF_NONE) return;
  // Queue behind anything already waiting, so replies keep their order.
  if (s_txq_count > 0 || s_congested || !tx_try(data, len)) {
    ESP_LOGD(TAG, "tx deferred (%u B, %u queued)", (unsigned)len, s_txq_count);
    tx_enqueue(data, len);
  }
}

void imk_service_tx_tick(void) {
  if (s_txq_count == 0) return;
  if (!s_connected || !s_notify_enabled || s_gatts_if == ESP_GATT_IF_NONE) {
    s_txq_head = s_txq_count = 0;  // link gone; the app will retry its command
    return;
  }
  while (s_txq_count > 0) {
    tx_frame_t *f = &s_txq[s_txq_head];
    if ((xTaskGetTickCount() - f->queued) > pdMS_TO_TICKS(TXQ_RETRY_MS)) {
      ESP_LOGW(TAG, "tx frame expired after %d ms — dropped", TXQ_RETRY_MS);
      s_txq_head = (s_txq_head + 1) % TXQ_SLOTS;
      s_txq_count--;
      continue;
    }
    if (s_congested || !tx_try(f->data, f->len)) return;  // still blocked
    s_txq_head = (s_txq_head + 1) % TXQ_SLOTS;
    s_txq_count--;
  }
}

bool imk_service_conn_params(uint16_t *interval, uint16_t *latency, uint16_t *timeout) {
  if (!s_connected || s_ll_interval == 0) return false;
  if (interval) *interval = s_ll_interval;
  if (latency) *latency = s_ll_latency;
  if (timeout) *timeout = s_ll_timeout;
  return true;
}

bool imk_service_connected(void) { return s_connected; }

static void create_next_table(esp_gatt_if_t gatts_if) {
  switch (s_stage) {
    case 0: esp_ble_gatts_create_attr_tab(db_dev, gatts_if, D_NB, 0); break;
    case 1: esp_ble_gatts_create_attr_tab(db_bat, gatts_if, B_NB, 1); break;
    case 2: esp_ble_gatts_create_attr_tab(db_hid, gatts_if, H_NB, 2); break;
    case 3: esp_ble_gatts_create_attr_tab(db_cust, gatts_if, C_NB, 3); break;
    default: break;
  }
}

static void gap_handler(esp_gap_ble_cb_event_t event, esp_ble_gap_cb_param_t *param) {
  switch (event) {
    case ESP_GAP_BLE_ADV_DATA_SET_COMPLETE_EVT:
      esp_ble_gap_start_advertising(&adv_params);
      break;
    case ESP_GAP_BLE_ADV_START_COMPLETE_EVT:
      ESP_LOGI(TAG, "advertising as %s (%s)", DEVICE_NAME,
               param->adv_start_cmpl.status == ESP_BT_STATUS_SUCCESS ? "ok" : "FAIL");
      break;
    case ESP_GAP_BLE_AUTH_CMPL_EVT:
      ESP_LOGI(TAG, "auth complete: %s",
               param->ble_security.auth_cmpl.success ? "success" : "FAIL");
      if (param->ble_security.auth_cmpl.success) {
        // Re-select with the identity address (the connect event may have
        // carried a resolvable private address for a bonded host). Legacy
        // zero-address slots may only adopt a host HERE.
        imk_crypto_set_peer_addr_type(param->ble_security.auth_cmpl.addr_type);
        imk_crypto_select_host2(param->ble_security.auth_cmpl.bd_addr, true);
        if (s_switch_pending) {
          s_switch_pending = false;
          esp_timer_stop(s_switch_timer);
          esp_ble_gap_update_whitelist(false, s_switch_addr, s_switch_atype);
          adv_params.adv_filter_policy = ADV_FILTER_ALLOW_SCAN_ANY_CON_ANY;
          ESP_LOGI(TAG, "host switch complete");
        }
      }
      break;
    case ESP_GAP_BLE_UPDATE_CONN_PARAMS_EVT:
      s_ll_interval = param->update_conn_params.conn_int;
      s_ll_latency  = param->update_conn_params.latency;
      s_ll_timeout  = param->update_conn_params.timeout;
      ESP_LOGI(TAG, "conn params now: status=%d interval=%u (%.1fms) latency=%u timeout=%u (%ums)",
               param->update_conn_params.status,
               s_ll_interval, s_ll_interval * 1.25f, s_ll_latency,
               s_ll_timeout, s_ll_timeout * 10);
      break;
    case ESP_GAP_BLE_SEC_REQ_EVT:
      esp_ble_gap_security_rsp(param->ble_security.ble_req.bd_addr, true);
      break;
    case ESP_GAP_BLE_SCAN_PARAM_SET_COMPLETE_EVT:
      if (s_scanning) esp_ble_gap_start_scanning(0);  // stopped explicitly
      break;
    case ESP_GAP_BLE_SCAN_START_COMPLETE_EVT:
      ESP_LOGW(TAG, "scan started (%s)",
               param->scan_start_cmpl.status == ESP_BT_STATUS_SUCCESS ? "ok" : "FAIL");
      break;
    case ESP_GAP_BLE_SCAN_RESULT_EVT:
      if (s_scanning && param->scan_rst.search_evt == ESP_GAP_SEARCH_INQ_RES_EVT) {
        scan_record(param);
      }
      break;
    case ESP_GAP_BLE_SCAN_STOP_COMPLETE_EVT:
      ESP_LOGW(TAG, "scan stopped");
      break;
    default:
      break;
  }
}

static void gatts_handler(esp_gatts_cb_event_t event, esp_gatt_if_t gatts_if,
                          esp_ble_gatts_cb_param_t *param) {
  switch (event) {
    case ESP_GATTS_REG_EVT:
      s_gatts_if = gatts_if;
      esp_ble_gap_set_device_name(DEVICE_NAME);
      esp_err_t adv_rc = esp_ble_gap_config_adv_data(&adv_data);
      if (adv_rc != ESP_OK) ESP_LOGE(TAG, "config_adv_data failed: %s", esp_err_to_name(adv_rc));
      s_stage = 0;
      create_next_table(gatts_if);
      break;
    case ESP_GATTS_CREAT_ATTR_TAB_EVT: {
      if (param->add_attr_tab.status != ESP_GATT_OK) {
        ESP_LOGE(TAG, "attr table %d failed: status=%d", s_stage, param->add_attr_tab.status);
        break;
      }
      const uint16_t *h = param->add_attr_tab.handles;
      switch (s_stage) {
        case 0: esp_ble_gatts_start_service(h[D_SVC]); break;
        case 1: esp_ble_gatts_start_service(h[B_SVC]); break;
        case 2: esp_ble_gatts_start_service(h[H_SVC]); break;
        case 3:
          h_cmd_val = h[C_CMD_VAL]; h_resp_val = h[C_RESP_VAL]; h_resp_cccd = h[C_RESP_CCCD];
          esp_ble_gatts_start_service(h[C_SVC]);
          ESP_LOGI(TAG, "all services started");
          break;
      }
      if (s_stage < 3) { s_stage++; create_next_table(gatts_if); }
      break;
    }
    case ESP_GATTS_CONNECT_EVT: {
      s_conn_id = param->connect.conn_id;
      s_connected = true;
      // Do NOT request low-power connection parameters here: asking for slave
      // latency while macOS is still doing service discovery starves the link
      // and it drops with supervision timeout (rsn 0x8). Per the immurok spec,
      // the update is requested ~30 s after connect, once discovery is done.
      memcpy(s_peer_bda, param->connect.remote_bda, sizeof(s_peer_bda));
      imk_crypto_select_host(s_peer_bda);
      esp_timer_start_once(s_conn_param_timer, 30 * 1000 * 1000);
      fingerprint_led_set_connected(true);
      ESP_LOGI(TAG, "host connected: %02x:%02x:%02x:%02x:%02x:%02x slot=%d paired=%d",
               s_peer_bda[0], s_peer_bda[1], s_peer_bda[2],
               s_peer_bda[3], s_peer_bda[4], s_peer_bda[5],
               imk_crypto_active_slot(), imk_crypto_is_paired() ? 1 : 0);
      break;
    }
    case ESP_GATTS_DISCONNECT_EVT:
      s_connected = false;
      s_notify_enabled = false;
      s_txq_head = s_txq_count = 0;  // nothing queued survives the link
      s_congested = false;
      esp_timer_stop(s_conn_param_timer);
      imk_proto_on_disconnect();
      s_ll_interval = s_ll_latency = s_ll_timeout = 0;
      fingerprint_led_set_connected(false);
      adv_params.adv_filter_policy = s_switch_pending
          ? ADV_FILTER_ALLOW_SCAN_ANY_CON_WLST
          : ADV_FILTER_ALLOW_SCAN_ANY_CON_ANY;
      // The reason code is the whole diagnosis for a flapping link:
      // 0x08 supervision timeout (radio/params), 0x13 remote terminated
      // (the host chose to drop us), 0x16 local terminated, 0x3E failed to
      // establish, 0x22 LMP timeout.
      ESP_LOGW(TAG, "host disconnected: reason 0x%02x%s",
               param->disconnect.reason,
               s_switch_pending ? " (whitelist: switch target)" : "");
      esp_ble_gap_start_advertising(&adv_params);
      break;
    case ESP_GATTS_CONGEST_EVT:
      // The controller tells us when its buffers fill and when they drain.
      // While congested every send would be refused, so don't even try.
      s_congested = param->congest.congested;
      ESP_LOGD(TAG, "tx %s", s_congested ? "congested" : "clear");
      if (!s_congested) imk_service_tx_tick();  // drain as soon as it clears
      break;
    case ESP_GATTS_WRITE_EVT:
      if (param->write.handle == h_cmd_val) {
        imk_proto_handle(param->write.value, param->write.len);
      } else if (param->write.handle == h_resp_cccd && param->write.len == 2) {
        s_notify_enabled = (param->write.value[0] & 0x01) != 0;
        ESP_LOGI(TAG, "immurok notifications %s", s_notify_enabled ? "on" : "off");
      }
      if (param->write.need_rsp) {
        esp_ble_gatts_send_response(gatts_if, param->write.conn_id, param->write.trans_id, ESP_GATT_OK, NULL);
      }
      break;
    default:
      break;
  }
}

void imk_service_start(void) {
  esp_bt_controller_config_t bt_cfg = BT_CONTROLLER_INIT_CONFIG_DEFAULT();
  ESP_ERROR_CHECK(esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT));
  ESP_ERROR_CHECK(esp_bt_controller_init(&bt_cfg));
  ESP_ERROR_CHECK(esp_bt_controller_enable(ESP_BT_MODE_BLE));
  ESP_ERROR_CHECK(esp_bluedroid_init());
  ESP_ERROR_CHECK(esp_bluedroid_enable());

  ESP_ERROR_CHECK(esp_ble_gap_register_callback(gap_handler));
  ESP_ERROR_CHECK(esp_ble_gatts_register_callback(gatts_handler));

  esp_ble_auth_req_t auth = ESP_LE_AUTH_REQ_SC_BOND;
  esp_ble_io_cap_t iocap = ESP_IO_CAP_NONE;
  uint8_t key_size = 16;
  uint8_t init_key = ESP_BLE_ENC_KEY_MASK | ESP_BLE_ID_KEY_MASK;
  uint8_t rsp_key = ESP_BLE_ENC_KEY_MASK | ESP_BLE_ID_KEY_MASK;
  esp_ble_gap_set_security_param(ESP_BLE_SM_AUTHEN_REQ_MODE, &auth, sizeof(auth));
  esp_ble_gap_set_security_param(ESP_BLE_SM_IOCAP_MODE, &iocap, sizeof(iocap));
  esp_ble_gap_set_security_param(ESP_BLE_SM_MAX_KEY_SIZE, &key_size, sizeof(key_size));
  esp_ble_gap_set_security_param(ESP_BLE_SM_SET_INIT_KEY, &init_key, sizeof(init_key));
  esp_ble_gap_set_security_param(ESP_BLE_SM_SET_RSP_KEY, &rsp_key, sizeof(rsp_key));

  const esp_timer_create_args_t targs = {.callback = conn_param_timer_cb, .name = "connparam"};
  ESP_ERROR_CHECK(esp_timer_create(&targs, &s_conn_param_timer));

  esp_ble_gatt_set_local_mtu(200);
  ESP_ERROR_CHECK(esp_ble_gatts_app_register(0));
  ESP_LOGI(TAG, "BLE service starting");
}
