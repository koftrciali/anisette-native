#include "adi/state.hpp"
#include <cassert>
#include <stdexcept>
#include <string>
int main() {
  std::array<std::uint8_t, 16> id{}, host{};
  for (int i = 0; i < 16; ++i) {
    id[i] = static_cast<std::uint8_t>(i + 12);
    host[i] = static_cast<std::uint8_t>(i + 34);
  }
  std::string json =
      "{\"provider\":\"macos-adid\",\"version\":1,\"binary_sha256\":\"";
  json += adi::BINARY_SHA256;
  json += "\",\"identifier\":[";
  for (int i = 0; i < 16; ++i) {
    if (i)
      json += ",";
    json += std::to_string(id[i]);
  }
  json += "],\"host_uuid\":[";
  for (int i = 0; i < 16; ++i) {
    if (i)
      json += ",";
    json += std::to_string(host[i]);
  }
  json += "],\"files\":{\"/var/db/fpsd/adi/state\":\"AP8AgA==\"}}";
  std::vector<std::uint8_t> bytes(json.begin(), json.end());
  adi::LoadedState loaded;
  std::string error;
  assert(adi::load_state(bytes, id, loaded, error));
  assert(loaded.host_uuid == host);
  assert(loaded.fs.files().at("/var/db/fpsd/adi/state") ==
         std::vector<std::uint8_t>({0, 255, 0, 128}));
  id[0]++;
  assert(!adi::load_state(bytes, id, loaded, error));
  assert(!error.empty());
}
