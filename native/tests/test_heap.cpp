#include "adi/heap.hpp"
#include <cassert>
#include <string>

int main() {
  adi::Heap heap;
  std::string error;
  assert(heap.init(0x1000, 0x2000, error));

  uint64_t first = 0;
  uint64_t second = 0;
  assert(heap.allocate(64, 16, first, error));
  assert(heap.allocate(1, 4096, second, error));
  assert(first == 0x1000 && second == 0x2000);

  uint64_t address = 0;
  assert(!heap.allocate(UINT64_MAX, 16, address, error));
  assert(!error.empty());
  assert(heap.release(first, error));
  assert(heap.release(second, error));
  assert(heap.allocate(0x2000, 4096, address, error));
  assert(address == 0x1000);
  assert(!heap.allocate(1, 16, address, error));
  assert(!heap.release(0x1001, error));
  assert(!heap.release(0x1000, error));
}
