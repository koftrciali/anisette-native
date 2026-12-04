#include "adi/base64.hpp"
#include "adi/machine_internal.hpp"
#include "adi/state.hpp"

#include <cstdint>
#include <stdexcept>
#include <vector>

namespace {
void check(bool condition) {
  if (!condition)
    throw std::runtime_error("provisioning test failed");
}
} // namespace

int main() {
  using adi::detail::provisioning_finish_body;
  using adi::detail::provisioning_session_body;
  using adi::detail::provisioning_start_body;
  using adi::detail::set_routing_body;

  const std::vector<std::uint8_t> spim{0x10, 0x20, 0x30};
  check(provisioning_start_body(spim) ==
        std::vector<std::uint8_t>({0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                   0xfe, 0, 0, 0, 3, 0x10, 0x20, 0x30}));
  check(provisioning_session_body(0x12345678) ==
        std::vector<std::uint8_t>({0x12, 0x34, 0x56, 0x78}));
  check(provisioning_finish_body(0x01020304, {0xaa}, {0xbb, 0xcc}) ==
        std::vector<std::uint8_t>({1, 2, 3, 4, 0, 0, 0, 1, 0xaa, 0, 0, 0, 2,
                                   0xbb, 0xcc}));
  check(set_routing_body(0x0102030405060708ull) ==
        std::vector<std::uint8_t>({0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                   0xfe, 1, 2, 3, 4, 5, 6, 7, 8}));
  for (const auto &invalid : {std::vector<std::uint8_t>{},
                              std::vector<std::uint8_t>(65537, 0)}) {
    bool threw = false;
    try {
      provisioning_start_body(invalid);
    } catch (const std::runtime_error &) {
      threw = true;
    }
    check(threw);
  }
  bool zero_routing_threw = false;
  try {
    set_routing_body(0);
  } catch (const std::runtime_error &) {
    zero_routing_threw = true;
  }
  check(zero_routing_threw);

  adi::FileSystem fs;
  std::uint64_t fd = 0;
  const std::string path = "/var/db/fpsd/adi/state";
  check(fs.open(path, 0x202, fd) == 0);
  const std::vector<std::uint8_t> value{0, 255, 0, 128};
  std::size_t written = 0;
  check(fs.write(fd, value.data(), value.size(), written) == 0);
  check(written == value.size());
  check(fs.close(fd) == 0);

  std::array<std::uint8_t, 16> host_uuid{}, identifier{};
  for (std::size_t i = 0; i < 16; ++i) {
    host_uuid[i] = static_cast<std::uint8_t>(i + 20);
    identifier[i] = static_cast<std::uint8_t>(i + 40);
  }
  auto encoded = adi::export_state(fs, host_uuid, identifier);
  auto json_bytes = adi::base64_decode(encoded);
  check(json_bytes.has_value());
  adi::LoadedState loaded;
  std::string error;
  check(adi::load_state(*json_bytes, identifier, loaded, error));
  check(loaded.host_uuid == host_uuid);
  check(loaded.fs.files() == fs.files());
}
