#include "appfile.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>

#include "util.h"

namespace appfile {
namespace {

std::string dirname_of(const std::string& path) {
    const size_t slash = path.rfind('/');
    if (slash == std::string::npos) return ".";
    if (slash == 0) return "/";
    return path.substr(0, slash);
}

std::string basename_of(const std::string& path) {
    const size_t slash = path.rfind('/');
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

bool mkdir_p(const std::string& dir, std::string& error) {
    if (dir.empty() || dir == "/" || dir == ".") return true;
    struct stat st {};
    if (::stat(dir.c_str(), &st) == 0) {
        if (S_ISDIR(st.st_mode)) return true;
        error = dir + " exists and is not a directory";
        return false;
    }
    if (!mkdir_p(dirname_of(dir), error)) return false;
    if (::mkdir(dir.c_str(), 0755) != 0 && errno != EEXIST) {
        error = "mkdir " + dir + ": " + std::strerror(errno);
        return false;
    }
    return true;
}

bool write_all(int fd, const std::string& data) {
    size_t off = 0;
    while (off < data.size()) {
        ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

}  // namespace

json::Value application_data(const pkginv::Package& p) {
    json::Value o = json::obj();
    o.object["Name"] = json::str(p.name);
    o.object["Version"] = json::str(p.version);
    o.object["Release"] = json::str(p.revision);
    // hpkg versions have no epoch; rpm reports "0" for none (step0 AL2023 sample).
    o.object["Epoch"] = json::str("0");
    o.object["Publisher"] = json::str(!p.vendor.empty() ? p.vendor : p.packager);
    o.object["Architecture"] = json::str(p.architecture);
    o.object["ApplicationType"] = json::str("Unspecified");
    o.object["InstalledTime"] =
        json::str(p.installed_epoch > 0 ? util::iso8601_seconds(p.installed_epoch) : "");
    o.object["URL"] = json::str(p.url);
    o.object["Summary"] = json::str(p.summary);
    o.object["PackageId"] = json::str(
        !p.file_name.empty()
            ? p.file_name
            : p.name + "-" + p.full_version() + "-" +
                  (p.architecture.empty() ? std::string("any") : p.architecture) + ".hpkg");
    return o;
}

std::string render(const std::vector<pkginv::Package>& pkgs) {
    json::Value content = json::arr();
    for (const pkginv::Package& p : pkgs) content.array.push_back(application_data(p));
    json::Value root = json::obj();
    root.object["Content"] = content;
    return json::dump(root);
}

bool write_atomic(const std::string& path, const std::string& content, std::string& error) {
    const std::string dir = dirname_of(path);
    if (!mkdir_p(dir, error)) return false;
    const std::string tmp =
        (dir == "/" ? std::string("") : dir) + "/." + basename_of(path) + ".tmp." +
        std::to_string(::getpid());

    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        error = "open " + tmp + ": " + std::strerror(errno);
        return false;
    }
    bool ok = ::fchmod(fd, 0644) == 0;  // umask-independent
    if (ok) ok = write_all(fd, content);
    if (ok) ok = ::fsync(fd) == 0;
    const int saved = errno;
    if (::close(fd) != 0 && ok) ok = false;
    if (!ok) {
        error = "write " + tmp + ": " + std::strerror(saved ? saved : errno);
        ::unlink(tmp.c_str());
        return false;
    }
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        error = "rename " + tmp + " -> " + path + ": " + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    // Persist the rename itself (EC2 force-stops Haiku; TESTING.md 5.3).
    int dfd = ::open(dir.c_str(), O_RDONLY);
    if (dfd >= 0) {
        ::fsync(dfd);
        ::close(dfd);
    }
    return true;
}

bool ApplicationFileSink::submit(const std::vector<pkginv::Package>& packages,
                                 const std::string& capture_time, size_t& bytes,
                                 std::string& detail) {
    const std::string body = render(packages);
    std::string err;
    if (!write_atomic(path_, body, err)) {
        bytes = 0;
        detail = err;
        return false;
    }
    bytes = body.size();
    detail = "wrote " + path_ + " (" + std::to_string(packages.size()) +
             " AWS:Application entries, scan " + capture_time +
             "); the official amazon-ssm-agent uploads it on its next inventory run";
    return true;
}

}  // namespace appfile
