#include "adi/base64.hpp"
#include <cassert>
int main() {
  using namespace adi;
  assert(base64_encode(std::vector<std::uint8_t>{'f'}) == "Zg==");
  assert(base64_encode(std::vector<std::uint8_t>{'f', 'o'}) == "Zm8=");
  assert(base64_encode(std::vector<std::uint8_t>{'f', 'o', 'o'}) == "Zm9v");
  assert(base64_decode("AAH/") == std::vector<std::uint8_t>({0, 1, 255}));
  for (auto s : {"A", "AA=A", "AB==", "AAB=", "AA==x", "AA==\n"})
    assert(!base64_decode(s));
  assert(base64_decode("")->empty());
}
