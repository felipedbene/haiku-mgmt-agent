// pkginv.h -- installed-package enumeration for Haiku (patch self-report).
//
// SSM's stock software-inventory gatherer reads dpkg/rpm, so on Haiku it
// enumerates zero packages and PVRE sees a host that "does not report"
// (docs/patch-self-report.md). This module lists what pkgman actually has
// activated, behind a small interface so the mapping to the SSM inventory
// schema is testable on the build host with canned pkgman output.
//
// Read-only by construction: the only commands run are `pkgman search` (a
// solver query over the installed repositories, no transaction) and `ls`.
#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace pkginv {

// One activated package, as packagefs sees it.
struct Package {
    std::string name;          // openssl3
    std::string version;       // 3.0.16  (BPackageVersion without the revision)
    std::string revision;      // 1       ("" when the version has none)
    std::string architecture;  // arm64 | any | source
    std::string location;      // system | home
    std::string repository;    // origin repository when known, else ""
    std::string vendor;        // hpkg vendor when known, else ""
    std::string packager;      // hpkg packager when known, else ""
    std::string summary;       // hpkg summary when known, else ""
    std::string url;           // first hpkg URL when known, else ""
    std::string file_name;     // "openssl3-3.0.16-1-arm64.hpkg" when known
    int64_t installed_epoch = 0;  // mtime of the activated .hpkg, 0 if unknown

    // "3.0.16-1": the string pkgman prints and the .hpkg filename carries.
    std::string full_version() const;
};

// ---- pure helpers, host-testable (make check) ----

// Splits a BPackageVersion string at its revision: BPackageVersion::ToString
// (src/kits/package/PackageVersion.cpp:125) emits
// major[.minor[.micro]][~prerelease][-revision], and no other component may
// contain '-', so the last '-' (if any) starts the revision.
void split_revision(const std::string& full, std::string& version, std::string& revision);

// Parses `pkgman search --installed-only --all --details`. That command prints
// a TextTable (src/kits/shared/TextTable.cpp:231) with the columns
// Repository / Name / Version / Arch (src/bin/pkgman/command_search.cpp:345),
// a dash rule under the header, cells separated by two spaces and padded.
// Installed rows carry the repository "<system>" or "<home>". None of the
// four fields can contain whitespace, so rows split on whitespace. The header,
// the rule, "No matching packages found." and anything unrecognized are
// skipped. Output is sorted by (location, name) and de-duplicated.
std::vector<Package> parse_pkgman_search_details(const std::string& output);

// Fallback when pkgman is unusable: parses a newline-separated listing of
// .hpkg file names ("openssl3-3.0.16-1-arm64.hpkg") from one packages
// directory. Haiku's naming convention is name-version-revision-arch.hpkg;
// names never contain '-'. Entries that do not match are skipped.
std::vector<Package> parse_hpkg_filenames(const std::string& listing,
                                          const std::string& location);

// hpkg metadata read from `package list -i <file>` (PackageInfoPrinter,
// src/bin/package/PackageInfoPrinter.h:227-294: tab-indented "\tname: x",
// "\tsummary:", "\tvendor:", "\tpackager:", "\tURL:", "\tversion:",
// "\tarchitecture:"). The dump is a sequence of blocks, each introduced by a
// line "@@hpkg <path>" that the enumeration script prints before each file.
struct Meta {
    std::string path;  // full path of the .hpkg
    std::string name, version, architecture, vendor, packager, summary, url;
};
// Join key: install location + name + full version, so a package present in
// both system and home at different versions gets the right metadata for each.
std::string meta_key(const std::string& location, const std::string& name,
                     const std::string& full_version);
// "home" for paths under /boot/home, else "system".
std::string location_of_path(const std::string& path);

// Keyed by meta_key(location_of_path(path), name, version); first block wins.
std::map<std::string, Meta> parse_package_info_dump(const std::string& dump);

// Fills vendor/packager/summary/url/file_name (and architecture when empty)
// from `meta` for packages whose location, name and full version all match.
void enrich(std::vector<Package>& pkgs, const std::map<std::string, Meta>& meta);

// ---- the enumeration interface ----

class Source {
public:
    virtual ~Source() = default;
    // Fills `out` with every activated package. Returns false (and sets
    // `error`) only when nothing could be enumerated at all.
    virtual bool list(std::vector<Package>& out, std::string& error) = 0;
    // Short tag for logs: which path produced the list.
    virtual std::string describe() const = 0;
};

// Live Haiku source: `pkgman search -i -a -D`, falling back to the .hpkg
// names in /boot/system/packages and ~/config/packages when pkgman fails or
// returns nothing. Bounded: each command has a hard timeout.
class HaikuSource : public Source {
public:
    bool list(std::vector<Package>& out, std::string& error) override;
    std::string describe() const override { return last_path_; }

private:
    void add_metadata(std::vector<Package>& pkgs);
    std::string last_path_ = "none";
};

// Canned source for tests.
class StaticSource : public Source {
public:
    explicit StaticSource(std::vector<Package> pkgs, bool ok = true)
        : pkgs_(std::move(pkgs)), ok_(ok) {}
    bool list(std::vector<Package>& out, std::string& error) override {
        if (!ok_) { error = "static source failure"; return false; }
        out = pkgs_;
        return true;
    }
    std::string describe() const override { return "static"; }

private:
    std::vector<Package> pkgs_;
    bool ok_;
};

}  // namespace pkginv
