#pragma once
// Üst düzey API: binary + adi.pb + identifier -> anisette OTP header'ları.
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace adi {

struct Headers {
  std::string md;   // X-Apple-I-MD      = base64(otp)
  std::string md_m; // X-Apple-I-MD-M    = base64(mid)
  uint64_t rinfo;   // X-Apple-I-MD-RINFO (macOS = 67437824)
};

// binary_path: CoreADI-26.x86_64. adi_pb_json: adi.pb ham baytları
// (StateSnapshot). identifier: provisioning'de kullanılan 16 byte. Hata =>
// std::runtime_error.
bool generate_headers(const std::string &binary_path,
                      const std::vector<std::uint8_t> &adi_pb_json,
                      const std::array<std::uint8_t, 16> &identifier,
                      Headers &out, std::string &error);

} // namespace adi
