#pragma once
// Guest HEAP bölgesi için adres-defteri tutan allocator (gerçek belleği loader
// mmap eder; bu sınıf yalnız hangi aralığın boş/dolu olduğunu izler).
// anisette::memory::Heap portu.
#include <cstdint>
#include <map>
#include <string>

namespace adi {

// Davranış (Rust ile birebir):
//  - new(start,size): start==0 || size==0 || start+size taşarsa
//  std::invalid_argument.
//  - allocate(size,alignment): alignment power-of-two değilse
//  std::invalid_argument;
//      efektif boyut = max(size,32) alignment'a yukarı yuvarlanır; FIRST-FIT
//      (en küçük adresli uygun boş blok); yer yoksa std::bad_alloc. Dönen adres
//      alignment'lı.
//  - release(address): 0 => no-op; canlı tahsis başı değilse
//  std::runtime_error;
//      bitişik boş bloklarla birleştirir (coalesce).
class Heap {
public:
  bool init(uint64_t start, uint64_t size, std::string &error);
  bool allocate(uint64_t size, uint64_t alignment, uint64_t &address,
                std::string &error);
  bool release(uint64_t address, std::string &error);

  // Monotonic high-water mark: the highest heap address ever handed out since
  // init() (never lowered by release). restore() uses it to copy back only the
  // touched prefix of the 16 MiB heap instead of the whole region.
  uint64_t high_water() const { return hwm_; }
  void raise_high_water(uint64_t h) {
    if (h > hwm_)
      hwm_ = h;
  }

private:
  std::map<uint64_t, uint64_t> free_; // start -> len
  std::map<uint64_t, uint64_t> used_; // start -> len
  uint64_t hwm_ = 0;                  // monotonic high-water mark
};

} // namespace adi
