#include "adi/filesystem.hpp"

#include "adi/fnv.hpp"

#include <algorithm>
#include <cstring>
#include <limits>

namespace adi {
namespace {
constexpr std::size_t MAX_FILES = 64, MAX_BYTES = 4 * 1024 * 1024;
}
FileSystem::FileSystem()
    : files_{{"/var/db/.AppleSetupUser", {}}},
      dirs_{"/",       "/Users",       "/Users/Shared",   "/var",
            "/var/db", "/var/db/fpsd", "/var/db/fpsd/adi"},
      next_fd_(3) {}
bool FileSystem::valid_path(std::string_view p) {
  if (p.empty() || p[0] != '/' || p.size() > 4096 ||
      p.find('\0') != std::string::npos)
    return false;
  if (p.size() == 1 && fnv1a_hash(p) == "/"_fh) // collision-proof at len 1
    return true;
  std::size_t start = 1;
  while (start <= p.size()) {
    auto end = p.find('/', start);
    auto part = p.substr(start, end == std::string::npos ? end : end - start);
    // Hashing the traversal guard cannot weaken it: "." and ".." always hash
    // to their own value and stay rejected; a collision could only over-reject.
    if (part.empty()) return false;
    switch (fnv1a_hash(part)) {
    case "."_fh:
    case ".."_fh:
      return false;
    default:
      break;
    }
    if (end == std::string::npos)
      break;
    start = end + 1;
  }
  return true;
}
bool FileSystem::exists(std::string_view p) const {
  return files_.count(p) || dirs_.count(p);
}
bool FileSystem::is_dir(std::string_view p) const {
  return dirs_.count(p) != 0;
}
int FileSystem::resize(std::string_view p, std::size_t n) {
  auto it = files_.find(p);
  if (it == files_.end())
    return 2;
  std::size_t total = 0;
  for (auto &f : files_)
    total += f.second.size();
  if (n > 1024 * 1024 || total - it->second.size() + n > MAX_BYTES)
    return 28;
  it->second.resize(n);
  return 0;
}
int FileSystem::open(std::string_view p, uint64_t flags, uint64_t &fd) {
  if (!valid_path(p))
    return 22;
  if (descriptors_.size() >= 64)
    return 24;
  if (dirs_.count(p))
    return 21;
  auto it = files_.find(p);
  if (it == files_.end()) {
    if (!(flags & 0x200))
      return 2;
    if (files_.size() >= MAX_FILES)
      return 28;
    auto slash = p.rfind('/');
    if (slash == std::string_view::npos)
      return 22;
    std::string_view parent = slash ? p.substr(0, slash) : std::string_view("/");
    if (!dirs_.count(parent))
      return 2;
    it = files_.emplace(std::string(p), std::vector<std::uint8_t>{}).first;
  }
  if (flags & 0x400) {
    if (!(flags & 3))
      return 9;
    it->second.clear();
  }
  fd = next_fd_++;
  descriptors_.emplace(fd, Descriptor{std::string(p), 0, flags});
  return 0;
}
int FileSystem::close(uint64_t fd) {
  return descriptors_.erase(fd) ? 0 : 9;
}
int FileSystem::read(uint64_t fd, std::size_t n,
                     std::vector<std::uint8_t> &out) {
  auto d = descriptors_.find(fd);
  if (d == descriptors_.end())
    return 9;
  if ((d->second.flags & 3) == 1)
    return 9;
  auto f = files_.find(d->second.path);
  if (f == files_.end())
    return 2;
  auto a = std::min(d->second.offset, f->second.size()),
       b = std::min(a + n, f->second.size());
  out.assign(f->second.begin() + a, f->second.begin() + b);
  d->second.offset = b;
  return 0;
}
int FileSystem::write(uint64_t fd, const std::uint8_t *data,
                      std::size_t len, std::size_t &written) {
  auto d = descriptors_.find(fd);
  if (d == descriptors_.end())
    return 9;
  if (!(d->second.flags & 3))
    return 9;
  auto p = d->second.path;
  auto off = d->second.offset;
  if (len > SIZE_MAX - off)
    return 28;
  auto f = files_.find(p);
  if (f == files_.end())
    return 2;
  int e = resize(p, std::max(off + len, f->second.size()));
  if (e)
    return e;
  f = files_.find(p);
  if (len)
    std::copy(data, data + len, f->second.begin() + off);
  d->second.offset = off + len;
  written = len;
  return 0;
}
int FileSystem::truncate(uint64_t fd, std::size_t n) {
  auto d = descriptors_.find(fd);
  if (d == descriptors_.end())
    return 9;
  if (!(d->second.flags & 3))
    return 9;
  return resize(d->second.path, n);
}
int FileSystem::mkdir(std::string_view p) {
  if (!valid_path(p))
    return 22;
  if (exists(p))
    return 17;
  if (dirs_.size() >= MAX_FILES)
    return 28;
  auto s = p.rfind('/');
  if (s == std::string_view::npos)
    return 22;
  std::string_view parent = s ? p.substr(0, s) : std::string_view("/");
  if (!dirs_.count(parent))
    return 2;
  dirs_.insert(std::string(p));
  return 0;
}
int FileSystem::unlink(std::string_view p) {
  for (auto &d : descriptors_)
    if (std::string_view(d.second.path) == p)
      return 16;
  auto it = files_.find(p);
  if (it == files_.end())
    return 2;
  files_.erase(it);
  return 0;
}
int FileSystem::stat(std::string_view p,
                     std::array<std::uint8_t, 144> &raw) const {
  if (!valid_path(p))
    return 22;
  bool dir = dirs_.count(p);
  auto it = files_.find(p);
  if (!dir && it == files_.end())
    return 2;
  std::size_t size = dir ? 0 : it->second.size();
  std::uint32_t crc = ~0u;
  for (unsigned char b : p) {
    crc ^= b;
    for (int i = 0; i < 8; ++i)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0);
  }
  raw.fill(0);
  auto put = [&](std::size_t off, uint64_t v, std::size_t n) {
    for (std::size_t i = 0; i < n; ++i)
      raw[off + i] = static_cast<std::uint8_t>(v >> (8 * i));
  };
  put(0, 0x1000003, 4);
  put(4, (dir ? 0040000 : 0100000) | 0755, 2);
  put(6, dir ? 2 : 1, 2);
  put(8, 0x10000 + ((~crc) & 0xfffff), 8);
  put(16, 501, 4);
  put(20, 20, 4);
  put(96, size, 8);
  put(104, (size + 511) / 512, 8);
  put(112, 4096, 4);
  return 0;
}
int FileSystem::stat_fd(uint64_t fd,
                        std::array<std::uint8_t, 144> &out) const {
  auto d = descriptors_.find(fd);
  return d == descriptors_.end() ? 9 : stat(d->second.path, out);
}
} // namespace adi
