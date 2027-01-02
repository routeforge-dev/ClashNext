#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { MIN_MTU = 1280, MAX_MTU = 9000 };
enum { TUN_COMMAND_MAX = 512, MEASUREMENT_COMMAND_MAX = 4096 };
bool pump_prepare(const uint8_t *profile, size_t length, const uint8_t *selections, size_t selections_len, uint16_t mtu);
bool pump_start(int fd);
bool pump_bind_capture(const char *directory, const char *id);
char *pump_capture_request(const char *directory, const char *id, const uint8_t *request, size_t length);
char *pump_network_request(const char *directory, const char *id, const uint8_t *request, size_t length);
char *pump_measurements_request(const char *directory, const char *id, const uint8_t *request, size_t length);
char *pump_snapshot(void);
uint64_t pump_prepared_handle(void);
uint64_t pump_running_handle(void);
bool pump_select(const char *group, size_t glen, const char *member, size_t mlen);
char *pump_trace(uint64_t id);
void pump_stop(void);
