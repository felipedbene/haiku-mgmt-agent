#include "pkginv.h"

#include <algorithm>
#include <sstream>

#include "exec.h"
#include "log.h"
#include "util.h"

namespace pkginv {
namespace {

// A full solver load on a slow volume is seconds; this is a hard ceiling.
constexpr int kPkgmanTimeoutSeconds = 120;
constexpr int kListTimeoutSeconds = 30;
// ~250 packages on a base image, ~60 bytes per table row; far above that.
constexpr size_t kMaxCapture = 4 * 1024 * 1024;

std::vector<std::string> fields(const std::string& line) {
    std::vector<std::string> out;
    std::istringstream in(line);
    std::string f;
    while (in >> f) out.push_back(f);
    return out;
}

bool plausible_name(const std::string& s) {
    if (s.empty()) return false;
    for (char c : s) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '+';
        if (!ok) return false;
    }
    return true;
}

void sort_unique(std::vector<Package>& v) {
    std::sort(v.begin(), v.end(), [](const Package& a, const Package& b) {
        if (a.location != b.location) return a.location > b.location;  // system first
        if (a.name != b.name) return a.name < b.name;
        return a.full_version() < b.full_version();
    });
    v.erase(std::unique(v.begin(), v.end(),
                        [](const Package& a, const Package& b) {
                            return a.location == b.location && a.name == b.name &&
                                   a.full_version() == b.full_version() &&
                                   a.architecture == b.architecture;
                        }),
            v.end());
}

}  // namespace

std::string Package::full_version() const {
    return revision.empty() ? version : version + "-" + revision;
}

void split_revision(const std::string& full, std::string& version, std::string& revision) {
    const size_t dash = full.rfind('-');
    if (dash == std::string::npos || dash + 1 >= full.size()) {
        version = full;
        revision.clear();
        return;
    }
    const std::string tail = full.substr(dash + 1);
    // Revisions are uint32 (PackageVersion.h); anything else is not a revision.
    if (!std::all_of(tail.begin(), tail.end(), [](char c) { return c >= '0' && c <= '9'; })) {
        version = full;
        revision.clear();
        return;
    }
    version = full.substr(0, dash);
    revision = tail;
}

std::vector<Package> parse_pkgman_search_details(const std::string& output) {
    std::vector<Package> out;
    for (const std::string& raw : util::split(output, '\n')) {
        const std::vector<std::string> f = fields(raw);
        if (f.size() != 4) continue;  // header has 4 too; filtered below
        std::string location;
        if (f[0] == "<system>") location = "system";
        else if (f[0] == "<home>") location = "home";
        else continue;  // header, rule, or a remote repository row
        if (!plausible_name(f[1]) || f[2].empty()) continue;
        Package p;
        p.location = location;
        p.name = f[1];
        split_revision(f[2], p.version, p.revision);
        p.architecture = f[3];
        out.push_back(p);
    }
    sort_unique(out);
    return out;
}

std::vector<Package> parse_hpkg_filenames(const std::string& listing,
                                          const std::string& location) {
    std::vector<Package> out;
    const std::string ext = ".hpkg";
    for (std::string line : util::split(listing, '\n')) {
        line = util::trim(line);
        // Accept either bare names or full paths.
        const size_t slash = line.rfind('/');
        if (slash != std::string::npos) line = line.substr(slash + 1);
        if (line.size() <= ext.size() ||
            line.compare(line.size() - ext.size(), ext.size(), ext) != 0)
            continue;
        const std::string stem = line.substr(0, line.size() - ext.size());
        const size_t first = stem.find('-');
        const size_t last = stem.rfind('-');
        if (first == std::string::npos || last == first) continue;  // need name-ver-arch
        Package p;
        p.location = location;
        p.name = stem.substr(0, first);
        p.architecture = stem.substr(last + 1);
        split_revision(stem.substr(first + 1, last - first - 1), p.version, p.revision);
        if (!plausible_name(p.name) || p.version.empty() || p.architecture.empty()) continue;
        out.push_back(p);
    }
    sort_unique(out);
    return out;
}

bool HaikuSource::list(std::vector<Package>& out, std::string& error) {
    out.clear();
    exec::Result r = exec::run_shell("pkgman search --installed-only --all --details",
                                     kPkgmanTimeoutSeconds, "", kMaxCapture);
    if (r.error.empty() && r.exit_code == 0) {
        out = parse_pkgman_search_details(r.stdout_data);
        if (!out.empty()) {
            last_path_ = "pkgman";
            return true;
        }
    }
    logging::logf(logging::Warn,
                  "pkgman search gave no packages (exit %d%s%s); falling back to .hpkg names",
                  r.exit_code, r.error.empty() ? "" : ", ", r.error.c_str());

    const std::pair<const char*, const char*> dirs[] = {
        {"/boot/system/packages", "system"},
        {"/boot/home/config/packages", "home"},
    };
    for (const auto& d : dirs) {
        exec::Result l = exec::run_shell(std::string("ls -1 ") + d.first + " 2>/dev/null",
                                         kListTimeoutSeconds, "", kMaxCapture);
        std::vector<Package> part = parse_hpkg_filenames(l.stdout_data, d.second);
        out.insert(out.end(), part.begin(), part.end());
    }
    sort_unique(out);
    if (out.empty()) {
        last_path_ = "none";
        error = "no installed packages found via pkgman or /boot/system/packages";
        return false;
    }
    last_path_ = "hpkg-filenames";
    return true;
}

}  // namespace pkginv
