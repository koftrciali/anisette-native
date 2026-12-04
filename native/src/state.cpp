#include "adi/state.hpp"
#include "adi/base64.hpp"
#include "nlohmann/json.hpp"
#include <stdexcept>
#include <utility>

namespace adi {
std::string export_state(const FileSystem &fs,
                         const std::array<std::uint8_t, 16> &host_uuid,
                         const std::array<std::uint8_t, 16> &identifier) {
  using OrderedJson = nlohmann::ordered_json;
  OrderedJson files = OrderedJson::object();
  for (const auto &entry : fs.files()) {
    if (entry.first.rfind("/var/db/fpsd/adi/", 0) == 0)
      files[entry.first] = base64_encode(entry.second);
  }
  auto byte_array = [](const std::array<std::uint8_t, 16> &bytes) {
    OrderedJson result = OrderedJson::array();
    for (auto byte : bytes)
      result.push_back(byte);
    return result;
  };
  OrderedJson snapshot = OrderedJson::object();
  snapshot["provider"] = PROVIDER;
  snapshot["version"] = 1;
  snapshot["binary_sha256"] = BINARY_SHA256;
  snapshot["identifier"] = byte_array(identifier);
  snapshot["host_uuid"] = byte_array(host_uuid);
  snapshot["files"] = std::move(files);
  const std::string json = snapshot.dump();
  if (json.size() > MAX_STATE_BYTES)
    throw std::runtime_error("state too large");
  return base64_encode(reinterpret_cast<const std::uint8_t *>(json.data()),
                       json.size());
}

bool load_state(const std::vector<std::uint8_t> &bytes,
                const std::array<std::uint8_t, 16> &identifier,
                LoadedState &out, std::string &error) {
  try {
    if (bytes.size() > MAX_STATE_BYTES)
      throw std::runtime_error("state too large");
    auto j = nlohmann::json::parse(bytes.begin(), bytes.end());
    if (!j.is_object() || j.size() != 6 || !j.contains("provider") ||
        !j.contains("version") || !j.contains("binary_sha256") ||
        !j.contains("identifier") || !j.contains("host_uuid") ||
        !j.contains("files"))
      throw std::runtime_error("invalid state snapshot");
    if (j.at("provider").get<std::string>() != PROVIDER ||
        j.at("version").get<std::uint32_t>() != 1 ||
        j.at("binary_sha256").get<std::string>() != BINARY_SHA256)
      throw std::runtime_error("state backend, version or binary mismatch");
    auto get_array = [](const nlohmann::json &v) {
      std::array<std::uint8_t, 16> a{};
      if (!v.is_array() || v.size() != 16)
        throw std::runtime_error("invalid state snapshot");
      for (std::size_t i = 0; i < 16; ++i) {
        auto n = v.at(i).get<int>();
        if (n < 0 || n > 255)
          throw std::runtime_error("invalid state snapshot");
        a[i] = static_cast<std::uint8_t>(n);
      }
      return a;
    };
    if (get_array(j.at("identifier")) != identifier)
      throw std::runtime_error("state identity mismatch");
    auto host = get_array(j.at("host_uuid"));
    auto files = j.at("files");
    if (!files.is_object() || files.size() > 64)
      throw std::runtime_error("invalid state files");
    FileSystem fs;
    for (auto it = files.begin(); it != files.end(); ++it) {
      const auto &path = it.key();
      if (!FileSystem::valid_path(path) ||
          path.rfind("/var/db/fpsd/adi/", 0) != 0)
        throw std::runtime_error("invalid state path");
      auto decoded = base64_decode(it.value().get<std::string>());
      if (!decoded)
        throw std::runtime_error("invalid state encoding");
      uint64_t fd;
      if (fs.open(path, 0x202, fd))
        throw std::runtime_error("invalid state file");
      std::size_t written;
      if (fs.write(fd, decoded->data(), decoded->size(), written))
        throw std::runtime_error("state file exceeds limit");
      if (fs.close(fd))
        throw std::runtime_error("state close failed");
    }
    out = LoadedState{host, std::move(fs)};
    error.clear();
    return true;
  } catch (const std::exception &e) {
    error = e.what();
  } catch (...) {
    error = "invalid state snapshot";
  }
  return false;
}
} // namespace adi
