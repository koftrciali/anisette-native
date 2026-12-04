#pragma once
// Standart Base64 (RFC 4648, '+' '/' , '=' padding). Strict decode.
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace adi {

std::string base64_encode(const std::uint8_t *data, std::size_t len);
inline std::string base64_encode(const std::vector<std::uint8_t> &v) {
  return base64_encode(v.data(), v.size());
}
// Geçersiz karakter/padding => nullopt. Boşluk/satır sonu kabul edilmez
// (strict).
std::optional<std::vector<std::uint8_t>> base64_decode(const std::string &s);

} // namespace adi
