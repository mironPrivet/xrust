#ifndef XRUST_IOS_H
#define XRUST_IOS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Callback receiving NUL-terminated log messages from tun2proxy / xrust-ios.
typedef void (*xrust_ios_log_cb)(const char *level, const char *message);

/// Registers a global log callback (pass NULL to clear).
void xrust_ios_set_log_callback(xrust_ios_log_cb cb);

/// Returns a static NUL-terminated core version string (e.g. "XRUST Core 26.11.9").
const char *xrust_ios_version(void);

/// Validates an Xray/XRUST JSON configuration without starting the runtime.
/// Returns 0 on success, -1 on error (writes human-readable message to err_buf).
int32_t xrust_ios_validate_config(
    const char *config_json,
    char *err_buf,
    size_t err_buf_len
);

/// Starts XRUST with the given JSON configuration and optionally attaches tun2proxy
/// to `tun_fd` (pass -1 to run without TUN).
/// `packet_info` should be `true` for iOS utun file descriptors (4-byte AF header).
/// Returns 0 on success, negative error code on failure (writes message to err_buf).
int32_t xrust_ios_start(
    const char *config_json,
    int32_t tun_fd,
    uint16_t mtu,
    bool packet_info,
    char *err_buf,
    size_t err_buf_len
);

/// Stops both tun2proxy and XRUST cleanly and releases all resources.
void xrust_ios_stop(void);

/// Returns 1 if XRUST is currently running, 0 otherwise.
int32_t xrust_ios_is_running(void);

/// Pauses TUN packet forwarding (used when screen turns off / device sleeps)
/// while keeping the XRUST core ready for instant resume.
void xrust_ios_pause_tun(void);

/// Resumes TUN packet forwarding on `tun_fd` after sleep/pause and resets
/// stale outbound connections. Returns 0 on success, -1 on error.
int32_t xrust_ios_resume_tun(
    int32_t tun_fd,
    uint16_t mtu,
    bool packet_info,
    char *err_buf,
    size_t err_buf_len
);

/// Returns 1 if TUN forwarding is currently paused, 0 otherwise.
int32_t xrust_ios_is_tun_paused(void);

/// Resets pooled outbound & DNS connections (e.g. on Wi-Fi <-> Cellular handover).
void xrust_ios_reset_connections(void);

/// Queries total uplink and downlink bytes from XRUST traffic counters.
/// Returns 0 on success, -1 if not running.
int32_t xrust_ios_query_stats(int64_t *uplink_out, int64_t *downlink_out);

#ifdef __cplusplus
}
#endif

#endif // XRUST_IOS_H
