#pragma once

#include <switch.h>

#define ANSI_RESET   "\x1b[0m"
#define ANSI_RED     "\x1b[31m"
#define ANSI_GREEN   "\x1b[32m"
#define ANSI_YELLOW  "\x1b[33m"
#define ANSI_CYAN    "\x1b[36m"

/** Initialize thread-safe console + SD log file output. */
void LogOpen(const char *path);

/** Flush and close log file. */
void LogClose(void);

/** Thread-safe printf to console and log file. */
void LogMsg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
