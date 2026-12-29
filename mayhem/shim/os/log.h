#pragma once
// Linux shim: os_log is a no-op
#define os_log(l, ...) ((void)0)
#define os_log_error(l, ...) ((void)0)
#define os_log_debug(l, ...) ((void)0)
#define os_log_info(l, ...) ((void)0)
#define OS_LOG_DEFAULT 0
