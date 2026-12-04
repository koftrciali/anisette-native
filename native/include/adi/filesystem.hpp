#pragma once
// adid'in gördüğü in-memory dosya sistemi. macOS stat(2) 144-byte layout +
// errno davranışı. crates/adi-macos/src/filesystem.rs portu (BİREBİR).
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace adi {

// errno kodları (Rust'taki i32 ile aynı): 2 ENOENT, 9 EBADF, 16 EBUSY, 17
// EEXIST, 21 EISDIR, 22 EINVAL, 24 EMFILE, 28 ENOSPC. Metotlar 0=başarı,
// >0=errno döndürür.
class FileSystem {
public:
  // Varsayılan: files={"/var/db/.AppleSetupUser":[]},
  // dirs={"/","/Users","/Users/Shared",
  // "/var","/var/db","/var/db/fpsd","/var/db/fpsd/adi"}, next_fd=3.
  FileSystem();

  static bool valid_path(const std::string &path);
  bool exists(const std::string &path) const;
  bool is_dir(const std::string &path) const;

  int open(const std::string &path, uint64_t flags, uint64_t &out_fd);
  int close(uint64_t fd);
  int read(uint64_t fd, std::size_t n, std::vector<std::uint8_t> &out);
  int write(uint64_t fd, const std::uint8_t *data, std::size_t len,
            std::size_t &out_written);
  int truncate(uint64_t fd, std::size_t size);
  int mkdir(const std::string &path);
  int unlink(const std::string &path);
  int stat(const std::string &path, std::array<std::uint8_t, 144> &out) const;
  int stat_fd(uint64_t fd, std::array<std::uint8_t, 144> &out) const;

  // state yükleme / inceleme için (loader'ın doğrudan ihtiyacı yok).
  const std::map<std::string, std::vector<std::uint8_t>> &files() const {
    return files_;
  }

private:
  struct Descriptor {
    std::string path;
    std::size_t offset;
    uint64_t flags;
  };
  int resize(const std::string &path, std::size_t size);

  std::map<std::string, std::vector<std::uint8_t>> files_;
  std::set<std::string> dirs_;
  std::map<uint64_t, Descriptor> descriptors_;
  uint64_t next_fd_;
};

} // namespace adi
