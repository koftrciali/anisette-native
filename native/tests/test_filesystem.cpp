#include "adi/filesystem.hpp"
#include <algorithm>
#include <cassert>
int main() {
  adi::FileSystem fs;
  const std::string p = "/var/db/fpsd/adi/test";
  uint64_t fd = 0;
  assert(fs.open(p, 0, fd) == 2);
  assert(fs.open(p, 0x202, fd) == 0);
  std::size_t n = 0;
  const std::uint8_t bytes[] = {'a', 'b', 'c'};
  assert(fs.write(fd, bytes, 3, n) == 0 && n == 3);
  assert(fs.truncate(fd, 6) == 0);
  assert(fs.close(fd) == 0);
  assert(fs.open(p, 0, fd) == 0);
  std::vector<std::uint8_t> out;
  assert(fs.read(fd, 100, out) == 0 &&
         out == std::vector<std::uint8_t>({'a', 'b', 'c', 0, 0, 0}));
  assert(fs.write(fd, bytes, 1, n) == 9);
  assert(fs.close(fd) == 0);
  assert(fs.close(fd) == 9);
  for (auto x : {"../a", "/var/../a", "/var//a", "/var/./a"})
    assert(!adi::FileSystem::valid_path(x));
  assert(!adi::FileSystem::valid_path(std::string("/a\0b", 4)));
  std::array<std::uint8_t, 144> a{}, b{};
  assert(fs.stat("/var", a) == 0);
  assert(fs.stat("/var/db", b) == 0);
  assert(!std::equal(a.begin() + 8, a.begin() + 16, b.begin() + 8));
}
