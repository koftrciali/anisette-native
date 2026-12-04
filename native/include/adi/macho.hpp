#pragma once
// Thin x86_64 Mach-O executable parse: segmentler + klasik dyld_info bind'leri.
// crates/adi-macos/src/macho.rs portu. Chained fixups DESTEKLENMEZ (pinli
// binary klasik).
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace adi {

struct Segment {
  std::string name;
  uint64_t address = 0;
  uint64_t size = 0;
  std::size_t file_offset = 0;
  std::size_t file_size = 0;
  std::uint32_t protection = 0;
};

struct Bind {
  uint64_t address = 0;
  std::string symbol;
  std::int64_t addend = 0;
};

struct Image {
  std::vector<Segment> segments;
  std::vector<Bind> bindings;
  // Geçersiz görüntüde std::runtime_error fırlatır.
  static Image parse(const std::uint8_t *data, std::size_t len);
};

// Pinli binary (SHA256 doğrulanır) + parse edilmiş görüntü.
class Binary {
public:
  static constexpr uint64_t MAX_BINARY_BYTES = 32ull * 1024 * 1024;
  // Dosyayı okur, boyut ve SHA-256'yı (macos-26 adid) doğrular, görüntüyü parse
  // eder.
  static Binary open(const std::string &path);

  const std::vector<std::uint8_t> &bytes() const { return bytes_; }
  const Image &image() const { return image_; }

private:
  std::vector<std::uint8_t> bytes_;
  Image image_;
};

// Küçük yardımcı: ham baytların SHA-256'sını lowercase hex döndürür.
std::string sha256_hex(const std::uint8_t *data, std::size_t len);

} // namespace adi
