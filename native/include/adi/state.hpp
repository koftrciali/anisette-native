#pragma once
// adi.pb = StateSnapshot JSON zarfı (crates/anisette/src/protocol.rs). Decode +
// identifier doğrulama + FileSystem kurma
// (crates/adi-macos/src/state.rs::filesystem()).
#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "adi/filesystem.hpp"

namespace adi {

// StateSnapshot JSON alanları (serde, deny_unknown_fields):
//   provider:String, version:u32(=1), binary_sha256:String,
//   identifier:[u8;16], host_uuid:[u8;16], files: map<String,String(base64)>
// Not: serde [u8;16]'yı JSON'da 16 elemanlı sayı DİZİSİ olarak yazar
// ([a,b,...]).
inline constexpr const char *PROVIDER = "macos-adid";
inline constexpr const char *BINARY_SHA256 =
    "4b6b320f08edcf5d65ed1141399b76a8d9323fee2045c577c5d2f30f35a5dae1";
inline constexpr std::size_t MAX_STATE_BYTES = 3 * 1024 * 1024;

struct LoadedState {
  std::array<std::uint8_t, 16> host_uuid;
  FileSystem fs;
};

// adi_pb_json: adi.pb'nin ham baytları (StateSnapshot JSON). identifier: 16
// byte. Doğrular: boyut<=MAX_STATE_BYTES, provider==PROVIDER, version==1,
// binary_sha256==BINARY_SHA256, snapshot.identifier==identifier. Her dosya yolu
// valid_path && "/var/db/fpsd/adi/" ile başlamalı; değerler base64 -> FS'e
// yazılır. Hata => std::runtime_error (açıklayıcı mesaj).
bool load_state(const std::vector<std::uint8_t> &adi_pb_json,
                const std::array<std::uint8_t, 16> &identifier,
                LoadedState &out, std::string &error);

// Returns adi_pb: base64 of the StateSnapshot JSON envelope.
std::string export_state(const FileSystem &fs,
                         const std::array<std::uint8_t, 16> &host_uuid,
                         const std::array<std::uint8_t, 16> &identifier);

} // namespace adi
