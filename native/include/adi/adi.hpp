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

// Benchmark: boot once + checkpoint, then run `iters` warm header generations
// (the server's per-request hot path: load_state + switch_device + request_otp).
// Splits per-op timing into the state-parse step and the native hot path.
struct BenchResult {
  int iters = 0;
  double boot_ms = 0;       // one-time cold boot
  double checkpoint_ms = 0; // one-time checkpoint
  double parse_avg_ms = 0;  // per op: load_state (JSON parse + FS build)
  double work_avg_ms = 0;   // per op: switch_device + request_otp (native hot path)
  double switch_avg_ms = 0; // per op: switch_device (restore + load_state)
  double otp_avg_ms = 0;    // per op: request_otp (guest execution)
  double work_min_ms = 0;
  double work_p50_ms = 0;
  double work_p99_ms = 0;
  double total_avg_ms = 0;  // per op: parse + work
  double ops_per_sec = 0;   // 1000 / total_avg_ms
  Headers first;            // first iteration's headers (correctness spot-check)
};

bool run_bench(const std::string &binary_path,
               const std::vector<std::uint8_t> &adi_pb_json,
               const std::array<std::uint8_t, 16> &identifier, int iters,
               BenchResult &out, std::string &error);

} // namespace adi
