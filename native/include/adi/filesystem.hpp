#pragma once
// adid'in gördüğü in-memory dosya sistemi. macOS stat(2) 144-byte layout +
// errno davranışı. crates/adi-macos/src/filesystem.rs portu (BİREBİR).
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <string_view>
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

  // Path params are std::string_view: lookups hit the transparent (std::less<>)
  // maps below without allocating a std::string. Only insertion owns a copy.
  static bool valid_path(std::string_view path);
  bool exists(std::string_view path) const;
  bool is_dir(std::string_view path) const;

  int open(std::string_view path, uint64_t flags, uint64_t &out_fd);
  int close(uint64_t fd);
  int read(uint64_t fd, std::size_t n, std::vector<std::uint8_t> &out);
  int write(uint64_t fd, const std::uint8_t *data, std::size_t len,
            std::size_t &out_written);
  int truncate(uint64_t fd, std::size_t size);
  int mkdir(std::string_view path);
  int unlink(std::string_view path);
  int stat(std::string_view path, std::array<std::uint8_t, 144> &out) const;
  int stat_fd(uint64_t fd, std::array<std::uint8_t, 144> &out) const;

  // state yükleme / inceleme için (loader'ın doğrudan ihtiyacı yok).
  const std::map<std::string, std::vector<std::uint8_t>, std::less<>> &
  files() const {
    return files_;
  }

private:
  struct Descriptor {
    std::string path;
    std::size_t offset;
    uint64_t flags;
  };
  int resize(std::string_view path, std::size_t size);

  std::map<std::string, std::vector<std::uint8_t>, std::less<>> files_;
  std::set<std::string, std::less<>> dirs_;
  std::map<uint64_t, Descriptor> descriptors_;
  uint64_t next_fd_;
};

} // namespace adi
