#include "adi/adi.hpp"
#include "adi/base64.hpp"
#include "adi/fnv.hpp"

#include <array>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {
bool base64_text(const std::string &s) {
  for (unsigned char c : s)
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
          (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='))
      return false;
  return true;
}

int hexval(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

bool identifier(const std::string &s, std::array<std::uint8_t, 16> &out,
                std::string &error) {
  out = {};
  if (s.size() == 32) {
    for (std::size_t i = 0; i < 16; ++i) {
      int high = hexval(s[2 * i]);
      int low = hexval(s[2 * i + 1]);
      if (high < 0 || low < 0) {
        error = "identifier is not valid hex";
        return false;
      }
      out[i] = static_cast<std::uint8_t>((high << 4) | low);
    }
    error.clear();
    return true;
  }

  auto decoded = adi::base64_decode(s);
  if (!decoded || decoded->size() != out.size()) {
    error = "identifier must decode to 16 bytes";
    return false;
  }
  std::copy(decoded->begin(), decoded->end(), out.begin());
  error.clear();
  return true;
}
} // namespace

using adi::fnv1a_hash;
using adi::operator"" _fh;

int main(int argc, char **argv) {
  // optional: --bench N  (warm hot-path benchmark). Parse + strip it.
  int bench_iters = 0;
  std::vector<std::string> args;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (fnv1a_hash(a) == "--bench"_fh && i + 1 < argc) {
      bench_iters = std::atoi(argv[++i]);
      if (bench_iters < 1)
        bench_iters = 1;
    } else {
      args.push_back(std::move(a));
    }
  }
  if (args.size() < 2 || args.size() > 3) {
    std::cerr << "usage: adi-otp <adi.pb> <identifier> [binary] [--bench N]\n";
    return 1;
  }

  std::ifstream input(args[0].c_str(), std::ios::binary);
  if (!input) {
    std::cerr << "cannot open " << args[0] << '\n';
    return 1;
  }
  std::string contents((std::istreambuf_iterator<char>(input)), {});
  if (!input.eof() && input.fail()) {
    std::cerr << "failed to read adi.pb\n";
    return 1;
  }

  std::vector<std::uint8_t> state;
  if (base64_text(contents)) {
    auto decoded = adi::base64_decode(contents);
    if (!decoded) {
      std::cerr << "adi.pb contains invalid base64\n";
      return 1;
    }
    state = std::move(*decoded);
  } else {
    state.assign(contents.begin(), contents.end());
  }

  std::string error;
  std::array<std::uint8_t, 16> id{};
  if (!identifier(args[1], id, error)) {
    std::cerr << error << '\n';
    return 1;
  }

  const std::string binary =
      args.size() == 3 ? args[2] : "assets/local/CoreADI-26.x86_64";
  if (bench_iters > 0) {
    adi::BenchResult r;
    if (!adi::run_bench(binary, state, id, bench_iters, r, error)) {
      std::cerr << error << '\n';
      return 1;
    }
    std::cout << "iters               : " << r.iters << '\n';
    std::cout << "cold boot      (ms) : " << r.boot_ms << '\n';
    std::cout << "checkpoint     (ms) : " << r.checkpoint_ms << '\n';
    std::cout << "parse/op       (ms) : " << r.parse_avg_ms << '\n';
    std::cout << "work/op avg    (ms) : " << r.work_avg_ms << '\n';
    std::cout << "  switch/op    (ms) : " << r.switch_avg_ms << '\n';
    std::cout << "  otp/op       (ms) : " << r.otp_avg_ms << '\n';
    std::cout << "work/op min    (ms) : " << r.work_min_ms << '\n';
    std::cout << "work/op p50    (ms) : " << r.work_p50_ms << '\n';
    std::cout << "work/op p99    (ms) : " << r.work_p99_ms << '\n';
    std::cout << "total/op       (ms) : " << r.total_avg_ms << '\n';
    std::cout << "throughput  (ops/s) : " << r.ops_per_sec << '\n';
    std::cout << "first MD-M          : " << r.first.md_m << '\n';
    std::cout << "first RINFO         : " << r.first.rinfo << '\n';
    return 0;
  }

  adi::Headers headers;
  if (!adi::generate_headers(binary, state, id, headers, error)) {
    std::cerr << error << '\n';
    return 1;
  }

  std::cout << "X-Apple-I-MD        : " << headers.md << '\n';
  std::cout << "X-Apple-I-MD-M      : " << headers.md_m << '\n';
  std::cout << "X-Apple-I-MD-RINFO  : " << headers.rinfo << '\n';
  return 0;
}
