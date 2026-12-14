// appfile.h -- AWS:Application inventory file for the official amazon-ssm-agent
// (docs/patch-self-report.md, path A).
//
// The official agent's application gatherer reads
// "/var/lib/" + lower(PlatformName) + "/inventory/application.json" on the
// platforms listed in inventoryApplicationFileSupportedPlatforms
// (amazon-ssm-agent agent/plugins/inventory/gatherers/application/
// dataProvider_unix.go:69,114-131), unmarshals {"Content":[ApplicationData...]}
// (:38-40, :232-238; fields model/model.go:78-91) and uploads it as
// AWS:Application with its own credentials. The Haiku port adds "Haiku" to that
// list, so this module only has to write the file: the feature generates the
// data, the official agent ships it.
#pragma once

#include <string>
#include <vector>

#include "json.h"
#include "pkginv.h"
#include "selfscan.h"

namespace appfile {

// PlatformName "Haiku" -> /var/lib/haiku/... (dataProvider_unix.go:117).
// Overridable with --application-file in case /var/lib resolves elsewhere.
constexpr const char* kDefaultPath = "/var/lib/haiku/inventory/application.json";

// One model.ApplicationData object. All values are strings:
//   Name, Version (no revision), Release (hpkg revision), Epoch ("0"),
//   Publisher (vendor, else packager), Architecture (arm64|any|...),
//   ApplicationType ("Unspecified", as rpm reports an empty group),
//   InstalledTime (RFC 3339 UTC of the .hpkg mtime, "" if unknown),
//   URL, Summary, PackageId (the .hpkg file name).
json::Value application_data(const pkginv::Package& p);

// {"Content":[...]} -- an empty list still yields {"Content":[]} so a host
// with nothing enumerated replaces stale data instead of keeping it.
std::string render(const std::vector<pkginv::Package>& pkgs);

// Atomic replace: mkdir -p the parent (0755), write <dir>/.<base>.tmp.<pid>,
// fchmod 0644, fsync, rename over `path`, fsync the directory. On any failure
// the old file is untouched and the temp file removed.
bool write_atomic(const std::string& path, const std::string& content, std::string& error);

// selfscan::Sink that renders and writes the file. run_cycle calls submit with
// patch::state_mutex() held, so the write never overlaps a patch document.
class ApplicationFileSink : public selfscan::Sink {
public:
    explicit ApplicationFileSink(std::string path) : path_(std::move(path)) {}
    bool submit(const std::vector<pkginv::Package>& packages, const std::string& capture_time,
                size_t& bytes, std::string& detail) override;
    std::string describe() const override { return "application-file:" + path_; }

private:
    std::string path_;
};

}  // namespace appfile
