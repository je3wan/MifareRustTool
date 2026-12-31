/*
 * MifareLinuxTool - C ABI for the native GUIs.
 *
 * Link against libyamt (shared or static). The yamt_* symbol names and
 * YAMT_LOG_* constants are kept as the stable ABI identifiers.
 * All reader access is automatic:
 * every operation scans USB (ACR122U) and serial ports (PN532 UART) and opens
 * the connected reader. No manual reader selection exists.
 *
 * Operations return 0 on success and non-zero on failure. The last error is
 * available from yamt_core_last_error(). Logs are delivered synchronously on
 * the calling thread; GUIs must marshal them to their UI thread.
 */
#ifndef YAMT_CORE_H
#define YAMT_CORE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    YAMT_LOG_TRACE = 0,
    YAMT_LOG_DEBUG = 1,
    YAMT_LOG_INFO = 2,
    YAMT_LOG_WARNING = 3,
    YAMT_LOG_ERROR = 4,
    YAMT_LOG_CRITICAL = 5
} YamtLogLevel;

typedef void (*yamt_log_callback)(int level, const char *message, void *userdata);

typedef struct YamtCore YamtCore;

/* Library version, e.g. "1.4.0". */
const char *yamt_version(void);

YamtCore *yamt_core_new(void);
void yamt_core_free(YamtCore *core);

/* Register the log sink (callback == NULL clears it). */
void yamt_core_set_log_callback(YamtCore *core, yamt_log_callback callback, void *userdata);

/* Base directory for dumps/ (yamt_read writes <base>/dumps/<UID>_<time>.dump).
 * NULL or "" restores the default (current directory / $YAMT_HOME). */
void yamt_core_set_base_dir(YamtCore *core, const char *dir);

/* Last error message; valid until the next call on this core. */
const char *yamt_core_last_error(const YamtCore *core);

/* Description of the auto-detected reader, or NULL if none is attached.
 * The returned string must be released with yamt_string_free(). */
char *yamt_reader_describe(void);
void yamt_string_free(char *text);

/* Operations (all auto-detect the reader). */
int yamt_identify(YamtCore *core);
int yamt_read(YamtCore *core, char *out_path, size_t out_path_len);
int yamt_write(YamtCore *core, const char *dump_path);
int yamt_reset(YamtCore *core);

/* input_hex: NULL/"" = default UID, 8 hex digits = 4-byte UID,
 * 32 hex digits = full 16-byte block 0. factory_format == 0 only rewrites
 * the manufacturer block (no wipe). */
int yamt_format(YamtCore *core, const char *input_hex, int factory_format);

/* Write-tab helper: returns 0 when dump_path is a valid 1024-byte MIFARE
 * dump and fills out_summary (optional, may be NULL) with a one-line summary. */
int yamt_validate_dump(const char *dump_path, char *out_summary, size_t out_summary_len);

#ifdef __cplusplus
}
#endif

#endif /* YAMT_CORE_H */
