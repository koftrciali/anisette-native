#include "adi/adi.hpp"
#include "adi/base64.hpp"

#include <array>
#include <cctype>
#include <cstdint>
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

int main(int argc, char **argv) {
  if (argc < 3 || argc > 4) {
    std::cerr << "usage: adi-otp <adi.pb> <identifier> [binary]\n";
    return 1;
  }

  std::ifstream input(argv[1], std::ios::binary);
  if (!input) {
    std::cerr << "cannot open " << argv[1] << '\n';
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
  if (!identifier(argv[2], id, error)) {
    std::cerr << error << '\n';
    return 1;
  }

  const std::string binary =
      argc == 4 ? argv[3] : "assets/local/CoreADI-26.x86_64";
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
