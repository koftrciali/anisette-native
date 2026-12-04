// crates/adi-macos/src/macho.rs + lib.rs::Binary portu (C++17, native).
#include "adi/macho.hpp"

#include "adi/fnv.hpp"

#include <array>
#include <cstring>
#include <fstream>
#include <stdexcept>

namespace adi {
namespace {

constexpr std::size_t MAX_SEGMENTS = 64;
constexpr std::size_t MAX_BINDINGS = 16384;
constexpr uint64_t MAX_MAPPED_BYTES = 64ull * 1024 * 1024;
constexpr const char *EXPECTED_SHA256 =
    "4b6b320f08edcf5d65ed1141399b76a8d9323fee2045c577c5d2f30f35a5dae1";

[[noreturn]] void invalid(const char *message) {
  throw std::runtime_error(std::string("invalid Mach-O image: ") + message);
}

const std::uint8_t *at(const std::uint8_t *d, std::size_t len, std::size_t o,
                       std::size_t n) {
  std::size_t end;
  if (__builtin_add_overflow(o, n, &end) || end > len)
    invalid("truncated image");
  return d + o;
}
std::uint32_t u32_at(const std::uint8_t *d, std::size_t len, std::size_t o) {
  const std::uint8_t *b = at(d, len, o, 4);
  return std::uint32_t(b[0]) | (std::uint32_t(b[1]) << 8) |
         (std::uint32_t(b[2]) << 16) | (std::uint32_t(b[3]) << 24);
}
uint64_t u64_at(const std::uint8_t *d, std::size_t len, std::size_t o) {
  const std::uint8_t *b = at(d, len, o, 8);
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i)
    v |= uint64_t(b[i]) << (i * 8);
  return v;
}
// ULEB/SLEB128 — macho.rs::leb birebir.
uint64_t leb(const std::uint8_t *d, std::size_t len, std::size_t &o,
                  bool sign) {
  uint64_t value = 0;
  for (int i = 0; i < 10; ++i) {
    if (o >= len)
      invalid("truncated LEB");
    std::uint8_t b = d[o++];
    if (i == 9 && (sign ? (b != 0 && b != 0x7f) : (b > 1)))
      invalid("LEB overflow");
    value |= uint64_t(b & 0x7f) << (i * 7);
    if ((b & 0x80) == 0) {
      if (sign && i < 9 && (b & 0x40))
        value |= ~0ull << ((i + 1) * 7);
      return value;
    }
  }
  invalid("LEB overflow");
}

// macho.rs::bind portu. Bir bind akışını işleyip image.bindings'e ekler.
void bind_stream(Image &self, const std::uint8_t *d, std::size_t len,
                 bool lazy) {
  std::size_t o = 0;
  std::size_t segment = 0;
  uint64_t seg_offset = 0;
  std::int64_t addend = 0;
  std::string symbol;
  while (o < len) {
    std::uint8_t b = d[o++];
    std::uint8_t imm = b & 0x0f;
    switch (b & 0xf0) {
    case 0x00: // BIND_OPCODE_DONE
      if (!lazy)
        return;
      break;
    case 0x10: // SET_DYLIB_ORDINAL_IMM
    case 0x30: // SET_DYLIB_SPECIAL_IMM
      break;
    case 0x20: // SET_DYLIB_ORDINAL_ULEB
      leb(d, len, o, false);
      break;
    case 0x40: { // SET_SYMBOL_TRAILING_FLAGS_IMM
      std::size_t p = o;
      while (p < len && d[p] != 0)
        ++p;
      if (p >= len)
        invalid("unterminated symbol");
      symbol.assign(reinterpret_cast<const char *>(d + o), p - o);
      o = p + 1;
      break;
    }
    case 0x50: // SET_TYPE_IMM
      if (imm != 1)
        invalid("unsupported bind type");
      break;
    case 0x60: // SET_ADDEND_SLEB
      addend = static_cast<std::int64_t>(leb(d, len, o, true));
      break;
    case 0x70: // SET_SEGMENT_AND_OFFSET_ULEB
      segment = imm;
      seg_offset = leb(d, len, o, false);
      break;
    case 0x80:                             // ADD_ADDR_ULEB
      seg_offset += leb(d, len, o, false); // wrapping
      break;
    case 0x90:   // DO_BIND
    case 0xa0:   // DO_BIND_ADD_ADDR_ULEB
    case 0xb0:   // DO_BIND_ADD_ADDR_IMM_SCALED
    case 0xc0: { // DO_BIND_ULEB_TIMES_SKIPPING_ULEB
      uint64_t cnt = 1, skip = 0;
      switch (b & 0xf0) {
      case 0xa0:
        skip = leb(d, len, o, false);
        break;
      case 0xb0:
        skip = uint64_t(imm) * 8;
        break;
      case 0xc0:
        cnt = leb(d, len, o, false);
        skip = leb(d, len, o, false);
        break;
      default:
        break;
      }
      if (cnt > MAX_BINDINGS || self.bindings.size() + cnt > MAX_BINDINGS)
        invalid("too many bindings");
      for (uint64_t i = 0; i < cnt; ++i) {
        if (segment >= self.segments.size())
          invalid("bad bind segment");
        const Segment &s = self.segments[segment];
        uint64_t end;
        if (fnv1a_hash(s.name) == "__PAGEZERO"_fh || symbol.empty() ||
            __builtin_add_overflow(seg_offset, 8ull, &end) || end > s.size) {
          invalid("binding outside segment");
        }
        self.bindings.push_back(Bind{s.address + seg_offset, symbol, addend});
        seg_offset = seg_offset + 8 + skip; // wrapping
      }
      break;
    }
    default:
      invalid("unsupported bind opcode");
    }
  }
}

// --- SHA-256 (kompakt, bağımsız) ------------------------------------------
struct Sha256 {
  std::uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  uint64_t total = 0;
  std::uint8_t buf[64];
  std::size_t buflen = 0;

  static std::uint32_t ror(std::uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
  }
  void block(const std::uint8_t *p) {
    static const std::uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
    std::uint32_t w[64];
    for (int i = 0; i < 16; ++i)
      w[i] = (std::uint32_t(p[i * 4]) << 24) |
             (std::uint32_t(p[i * 4 + 1]) << 16) |
             (std::uint32_t(p[i * 4 + 2]) << 8) | std::uint32_t(p[i * 4 + 3]);
    for (int i = 16; i < 64; ++i) {
      std::uint32_t s0 =
          ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
      std::uint32_t s1 =
          ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    std::uint32_t a = h[0], b = h[1], c = h[2], dd = h[3], e = h[4], f = h[5],
                  g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
      std::uint32_t S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25);
      std::uint32_t ch = (e & f) ^ (~e & g);
      std::uint32_t t1 = hh + S1 + ch + K[i] + w[i];
      std::uint32_t S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22);
      std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      std::uint32_t t2 = S0 + maj;
      hh = g;
      g = f;
      f = e;
      e = dd + t1;
      dd = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += dd;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
  }
  void update(const std::uint8_t *p, std::size_t n) {
    total += n;
    while (n) {
      std::size_t take = 64 - buflen;
      if (take > n)
        take = n;
      std::memcpy(buf + buflen, p, take);
      buflen += take;
      p += take;
      n -= take;
      if (buflen == 64) {
        block(buf);
        buflen = 0;
      }
    }
  }
  std::string hex() {
    uint64_t bits = total * 8;
    std::uint8_t pad = 0x80;
    update(&pad, 1);
    std::uint8_t zero = 0;
    while (buflen != 56)
      update(&zero, 1);
    std::uint8_t lenbe[8];
    for (int i = 0; i < 8; ++i)
      lenbe[i] = std::uint8_t(bits >> (56 - i * 8));
    update(lenbe, 8);
    static const char *hexd = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (int i = 0; i < 8; ++i)
      for (int s = 28; s >= 0; s -= 4)
        out.push_back(hexd[(h[i] >> s) & 0xf]);
    return out;
  }
};

} // namespace

std::string sha256_hex(const std::uint8_t *data, std::size_t len) {
  Sha256 s;
  s.update(data, len);
  return s.hex();
}

Image Image::parse(const std::uint8_t *data, std::size_t len) {
  if (u32_at(data, len, 0) != 0xfeedfacf ||
      u32_at(data, len, 4) != 0x01000007 || u32_at(data, len, 12) != 2) {
    invalid("expected thin x86_64 Mach-O executable");
  }
  std::size_t count = u32_at(data, len, 16);
  std::size_t cmds_len = u32_at(data, len, 20);
  const std::uint8_t *commands = at(data, len, 32, cmds_len);
  if (count > 1024)
    invalid("too many load commands");

  Image image;
  std::vector<std::array<std::size_t, 3>> streams; // (off,len,lazy)
  std::size_t offset = 0;
  uint64_t mapped = 0;

  for (std::size_t n = 0; n < count; ++n) {
    std::uint32_t kind = u32_at(commands, cmds_len, offset);
    std::size_t size = u32_at(commands, cmds_len, offset + 4);
    if (size < 8 || size % 8 != 0)
      invalid("invalid load command size");
    const std::uint8_t *c = at(commands, cmds_len, offset, size);
    offset += size;

    if (kind == 0x19) { // LC_SEGMENT_64
      const std::uint8_t *nb = at(c, size, 8, 16);
      std::size_t nlen = 0;
      while (nlen < 16 && nb[nlen] != 0)
        ++nlen;
      std::string name(reinterpret_cast<const char *>(nb), nlen);
      uint64_t address = u64_at(c, size, 24);
      uint64_t seg_size = u64_at(c, size, 32);
      uint64_t fo = u64_at(c, size, 40);
      uint64_t fs = u64_at(c, size, 48);
      std::uint32_t protection = u32_at(c, size, 60);
      if (image.segments.size() == MAX_SEGMENTS)
        invalid("too many segments");

      if (name != "__PAGEZERO") {
        if (seg_size < fs || seg_size > MAX_MAPPED_BYTES || address % 4096 != 0)
          invalid("invalid segment mapping");
        uint64_t end;
        if (__builtin_add_overflow(address, seg_size, &end))
          invalid("segment overflow");
        for (const Segment &s : image.segments) {
          if (s.name != "__PAGEZERO" && address < s.address + s.size &&
              s.address < end)
            invalid("overlapping segments");
        }
        mapped += seg_size;
        if (mapped > MAX_MAPPED_BYTES)
          invalid("image mapping exceeds limit");
        at(data, len, static_cast<std::size_t>(fo),
           static_cast<std::size_t>(fs));
      } else if (protection != 0 || fs != 0) {
        invalid("invalid PAGEZERO");
      }
      image.segments.push_back(
          Segment{name, address, seg_size, static_cast<std::size_t>(fo),
                  static_cast<std::size_t>(fs), protection});
    } else if (kind == 0x22 || kind == 0x80000022) { // LC_DYLD_INFO[_ONLY]
      const std::array<std::array<std::size_t, 3>, 3> fields = {
          {{16, 20, 0}, {24, 28, 0}, {32, 36, 1}}};
      for (const auto &f : fields)
        streams.push_back({u32_at(c, size, f[0]), u32_at(c, size, f[1]), f[2]});
    } else if (kind == 0x80000034) { // LC_DYLD_CHAINED_FIXUPS
      invalid("chained fixups unsupported");
    }
  }
  if (offset != cmds_len)
    invalid("load command size mismatch");

  for (const auto &s : streams) {
    const std::uint8_t *sd = at(data, len, s[0], s[1]);
    bind_stream(image, sd, s[1], s[2] != 0);
  }
  return image;
}

Binary Binary::open(const std::string &path) {
  std::ifstream f(path, std::ios::binary | std::ios::ate);
  if (!f)
    throw std::runtime_error("could not open ADI binary: " + path);
  std::streamoff sz = f.tellg();
  if (sz < 0)
    throw std::runtime_error("could not stat ADI binary");
  if (static_cast<uint64_t>(sz) > MAX_BINARY_BYTES)
    throw std::runtime_error("ADI binary exceeds size limit");
  Binary bin;
  bin.bytes_.resize(static_cast<std::size_t>(sz));
  f.seekg(0);
  f.read(reinterpret_cast<char *>(bin.bytes_.data()), sz);
  if (!f)
    throw std::runtime_error("could not read ADI binary");

  std::string got = sha256_hex(bin.bytes_.data(), bin.bytes_.size());
  if (got != EXPECTED_SHA256)
    throw std::runtime_error("unrecognized ADI binary SHA-256 (got " + got +
                             ")");

  bin.image_ = Image::parse(bin.bytes_.data(), bin.bytes_.size());
  return bin;
}

} // namespace adi
