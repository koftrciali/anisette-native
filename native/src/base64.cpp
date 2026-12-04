#include "adi/base64.hpp"

#include <array>

namespace adi {
namespace {
constexpr char alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
int value(char c) {
  if (c >= 'A' && c <= 'Z')
    return c - 'A';
  if (c >= 'a' && c <= 'z')
    return c - 'a' + 26;
  if (c >= '0' && c <= '9')
    return c - '0' + 52;
  if (c == '+')
    return 62;
  if (c == '/')
    return 63;
  return -1;
}
} // namespace
std::string base64_encode(const std::uint8_t *data, std::size_t len) {
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  for (std::size_t i = 0; i < len; i += 3) {
    const std::uint32_t n =
        (std::uint32_t(data[i]) << 16) |
        (i + 1 < len ? std::uint32_t(data[i + 1]) << 8 : 0) |
        (i + 2 < len ? data[i + 2] : 0);
    out.push_back(alphabet[(n >> 18) & 63]);
    out.push_back(alphabet[(n >> 12) & 63]);
    out.push_back(i + 1 < len ? alphabet[(n >> 6) & 63] : '=');
    out.push_back(i + 2 < len ? alphabet[n & 63] : '=');
  }
  return out;
}
std::optional<std::vector<std::uint8_t>> base64_decode(const std::string &s) {
  if (s.size() % 4)
    return std::nullopt;
  std::vector<std::uint8_t> out;
  out.reserve((s.size() / 4) * 3);
  for (std::size_t i = 0; i < s.size(); i += 4) {
    const bool last = i + 4 == s.size();
    const int a = value(s[i]), b = value(s[i + 1]);
    if (a < 0 || b < 0)
      return std::nullopt;
    const bool p2 = s[i + 2] == '=', p3 = s[i + 3] == '=';
    if (p2 && (!p3 || !last || (b & 15)))
      return std::nullopt;
    if (p3 && !p2 && (!last || (value(s[i + 2]) < 0) || (value(s[i + 2]) & 3)))
      return std::nullopt;
    const int c = p2 ? 0 : value(s[i + 2]);
    const int d = p3 ? 0 : value(s[i + 3]);
    if (c < 0 || d < 0)
      return std::nullopt;
    const std::uint32_t n = (std::uint32_t(a) << 18) |
                            (std::uint32_t(b) << 12) | (std::uint32_t(c) << 6) |
                            d;
    out.push_back((n >> 16) & 255);
    if (!p2)
      out.push_back((n >> 8) & 255);
    if (!p3)
      out.push_back(n & 255);
  }
  return out;
}
} // namespace adi
