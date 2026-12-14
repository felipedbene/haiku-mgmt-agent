#include "selfscan.h"

#include <unistd.h>

#include <cstdlib>
#include <mutex>

#include "log.h"
#include "patch.h"
#include "util.h"

namespace selfscan {

bool parse_interval(const std::string& text, int64_t& seconds, std::string& error) {
    const std::string t = util::lower(util::trim(text));
    if (t == "daily") { seconds = 24 * 3600; return true; }
    if (t == "hourly") { seconds = 3600; return true; }
    if (t == "off" || t == "0" || t == "never") { seconds = 0; return true; }
    if (t.empty()) { error = "empty interval"; return false; }

    int64_t mult = 1;
    std::string num = t;
    const char unit = t.back();
    if (unit == 's' || unit == 'm' || unit == 'h' || unit == 'd') {
        mult = unit == 's' ? 1 : unit == 'm' ? 60 : unit == 'h' ? 3600 : 86400;
        num = t.substr(0, t.size() - 1);
    }
    if (num.empty() || num.size() > 9) { error = "invalid interval '" + text + "'"; return false; }
    for (char c : num)
        if (c < '0' || c > '9') { error = "invalid interval '" + text + "'"; return false; }
    const int64_t v = std::atoll(num.c_str()) * mult;
    if (v == 0) { seconds = 0; return true; }
    if (v < kMinIntervalSeconds) {
        error = "interval '" + text + "' is below the " + std::to_string(kMinIntervalSeconds) +
                "s minimum";
        return false;
    }
    seconds = v;
    return true;
}

CycleResult run_cycle(pkginv::Source& source, Sink& sink, int64_t now) {
    CycleResult r;
    r.execution_id = "self-scan-" + std::to_string(now);

    std::unique_lock<std::mutex> lock(patch::state_mutex(), std::try_to_lock);
    if (!lock.owns_lock()) {
        r.detail = "patch document in progress; scan deferred";
        return r;
    }
    r.ran = true;

    std::vector<pkginv::Package> pkgs;
    std::string err;
    if (!source.list(pkgs, err)) {
        r.source = source.describe();
        r.detail = "enumeration failed: " + err;
        return r;
    }
    r.source = source.describe();
    r.packages = pkgs.size();
    // The sink runs with the mutex still held: the output (a local file the
    // official agent ships) is part of the shared patch state, and writing it
    // is bounded and fast. Sinks must not take state_mutex() themselves.
    r.ok = sink.submit(pkgs, util::iso8601_seconds(now), r.bytes, r.detail);
    return r;
}

std::string format_cycle_log(const CycleResult& r, int64_t next_run) {
    std::string s = "self-scan cycle";
    s += " execution_id=" + r.execution_id;
    s += std::string(" result=") + (!r.ran ? "skipped" : r.ok ? "ok" : "failed");
    s += " source=" + (r.source.empty() ? std::string("-") : r.source);
    s += " packages=" + std::to_string(r.packages);
    s += " bytes=" + std::to_string(r.bytes);
    s += " next_run=" + (next_run > 0 ? util::iso8601_seconds(next_run) : std::string("never"));
    s += " detail=\"" + util::clip(r.detail, 400, "...") + "\"";
    return s;
}

void run_loop(pkginv::Source& source, Sink& sink, const LoopOptions& opt) {
    auto stopping = [&] { return opt.stop && opt.stop->load(); };
    if (opt.interval_seconds <= 0) {
        logging::info("self-scan disabled (--patch-scan-interval off)");
        return;
    }
    // Startup scan only after the node is registered, when we are the agent.
    while (opt.registered && !opt.registered->load() && !stopping()) ::sleep(1);

    logging::logf(logging::Info, "self-scan loop started: interval=%llds sink=%s",
                  static_cast<long long>(opt.interval_seconds), sink.describe().c_str());
    int64_t next = util::now_epoch();
    while (!stopping()) {
        const int64_t now = util::now_epoch();
        if (now >= next) {
            CycleResult r = run_cycle(source, sink, now);
            next = util::now_epoch() + (r.ran ? opt.interval_seconds : kBusyRetrySeconds);
            logging::log(r.ran && !r.ok ? logging::Warn : logging::Info,
                         format_cycle_log(r, next));
        }
        ::sleep(1);
    }
    logging::info("self-scan loop stopping");
}

}  // namespace selfscan
