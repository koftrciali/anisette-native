#include "adi/heap.hpp"
#include <limits>
#include <string>

namespace adi {
bool Heap::init(uint64_t start, uint64_t size, std::string &error) {
  if (!start || !size || start > UINT64_MAX - size) {
    error = "invalid heap range";
    return false;
  }
  free_.clear();
  used_.clear();
  free_.emplace(start, size);
  hwm_ = start;
  error.clear();
  return true;
}
bool Heap::allocate(uint64_t size, uint64_t alignment, uint64_t &address,
                    std::string &error) {
  address = 0;
  if (!alignment || (alignment & (alignment - 1))) {
    error = "invalid allocation alignment";
    return false;
  }
  size = size < 32 ? 32 : size;
  if (size > UINT64_MAX - (alignment - 1)) {
    error = "allocation overflow";
    return false;
  }
  size = (size + alignment - 1) & ~(alignment - 1);
  for (auto it = free_.begin(); it != free_.end(); ++it) {
    auto start = it->first, len = it->second;
    if (start > UINT64_MAX - (alignment - 1))
      continue;
    auto addr = (start + alignment - 1) & ~(alignment - 1);
    if (addr > UINT64_MAX - size || start > UINT64_MAX - len)
      continue;
    auto end = addr + size, limit = start + len;
    if (end > limit)
      continue;
    free_.erase(it);
    if (addr > start)
      free_.emplace(start, addr - start);
    if (end < limit)
      free_.emplace(end, limit - end);
    used_.emplace(addr, size);
    if (end > hwm_)
      hwm_ = end;
    address = addr;
    error.clear();
    return true;
  }
  error = "heap exhausted";
  return false;
}
bool Heap::release(uint64_t address, std::string &error) {
  if (!address) {
    error.clear();
    return true;
  }
  auto it = used_.find(address);
  if (it == used_.end()) {
    error = "invalid heap release";
    return false;
  }
  uint64_t start = address, len = it->second;
  used_.erase(it);
  auto next = free_.lower_bound(address);
  if (next != free_.begin()) {
    auto prev = std::prev(next);
    if (prev->first + prev->second == address) {
      start = prev->first;
      len += prev->second;
      free_.erase(prev);
    }
  }
  next = free_.lower_bound(start + len);
  if (next != free_.end() && next->first == start + len) {
    len += next->second;
    free_.erase(next);
  }
  free_.emplace(start, len);
  error.clear();
  return true;
}
} // namespace adi
