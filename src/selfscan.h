// selfscan.h -- autonomous, scan-only patch self-report (docs/patch-self-report.md).
//
// A background loop that, once at startup and then every --patch-scan-interval,
// enumerates the installed Haiku packages (pkginv.h) and hands them to a Sink,
// which produces the inventory data PVRE reads. SCAN ONLY: nothing here
// installs, updates or removes a package.
#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

#include "pkginv.h"

namespace selfscan {

constexpr int64_t kDefaultIntervalSeconds = 24 * 3600;  // "daily"
constexpr int64_t kMinIntervalSeconds = 300;  // never hammer pkgman / the API
// If a pushed patch document holds the patch mutex, retry after this long.
constexpr int64_t kBusyRetrySeconds = 300;

// Parses --patch-scan-interval. Accepts "daily" (86400), "hourly" (3600),
// "off"/"0" (disabled -> 0), a bare number of seconds, or a number with an
// s/m/h/d suffix ("90m", "12h", "1d"). Values below kMinIntervalSeconds are
// rejected. Returns false and sets `error` on anything else.
bool parse_interval(const std::string& text, int64_t& seconds, std::string& error);

// Where a cycle's records go. The concrete sink (which SSM inventory type, and
// whether it is a PutInventory call or a file the official agent uploads) is
// chosen by the STEP 0 answer recorded in docs/patch-self-report.md.
class Sink {
public:
    virtual ~Sink() = default;
    // Returns false and sets `detail` on failure. On success `detail` says
    // what was submitted (path / API result) and `bytes` its size.
    virtual bool submit(const std::vector<pkginv::Package>& packages,
                        const std::string& capture_time, size_t& bytes,
                        std::string& detail) = 0;
    virtual std::string describe() const = 0;
};

struct CycleResult {
    bool ran = false;      // false => skipped (patch mutex busy, or stopping)
    bool ok = false;
    size_t packages = 0;
    size_t bytes = 0;
    std::string source;    // pkgman | hpkg-filenames | ...
    std::string detail;    // sink result or error
    std::string execution_id;  // self-scan-<unix_ts>
};

// One cycle: try-lock the patch mutex (skip if a patch document is running),
// enumerate, submit -- all with the mutex held. Never blocks on the mutex. `now` is injectable for tests.
CycleResult run_cycle(pkginv::Source& source, Sink& sink, int64_t now);

// Structured one-line log record for a cycle (key=value pairs).
std::string format_cycle_log(const CycleResult& r, int64_t next_run);

struct LoopOptions {
    int64_t interval_seconds = kDefaultIntervalSeconds;
    std::atomic<bool>* stop = nullptr;
    // When non-null the first scan waits until this flips true (haiku-mgmt-agent
    // is the registered SSM agent: scan after the first successful health_ping).
    // Null => start immediately (scan-only mode beside the official agent).
    std::atomic<bool>* registered = nullptr;
};

// Blocking loop; returns when *stop becomes true.
void run_loop(pkginv::Source& source, Sink& sink, const LoopOptions& opt);

}  // namespace selfscan
