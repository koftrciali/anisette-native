// adid XPC/CF sözleşmesi — xpc.rs native portu.
#include "adi/machine_internal.hpp"

#include <cstring>
#include <stdexcept>

namespace adi {

uint64_t xpc_object(Machine &m, XpcObject obj) {
  uint64_t p = m.object_alloc(64);
  m.impl().objects[p] = std::move(obj);
  return p;
}

// cells[name] (hücre adresi) — eksikse hata.
static uint64_t cell(Machine &m, const std::string &name) {
  auto it = m.impl().cells.find(name);
  if (it == m.impl().cells.end())
    throw std::runtime_error("missing data import");
  return it->second;
}
static uint64_t value(Machine &m, const std::string &name) {
  return Machine::read_u64(cell(m, name));
}
static const std::map<std::string, std::vector<std::uint8_t>> &
dictionary(Machine &m, uint64_t p) {
  auto it = m.impl().objects.find(p);
  if (it == m.impl().objects.end() || it->second.kind != XpcObject::Dictionary)
    throw std::runtime_error("invalid XPC dictionary");
  return it->second.dict;
}
static std::vector<std::uint8_t> read_vec(uint64_t addr, std::size_t n) {
  std::vector<std::uint8_t> v(n);
  if (n)
    Machine::read_mem(addr, v.data(), n);
  return v;
}

bool xpc_call(Machine &m, const std::string &name, const uint64_t a_[6],
              uint64_t &out) {
  const uint64_t a = a_[0], b = a_[1], c = a_[2], d = a_[3];
  auto &I = m.impl();
  uint64_t result;

  if (name == "xpc_connection_create_mach_service") {
    result = xpc_object(m, XpcObject{XpcObject::Listener, {}, {}, {}});
  } else if (name == "xpc_connection_set_event_handler") {
    auto bytes = read_vec(b, 48);
    uint64_t p = m.object_alloc(48);
    Machine::write_mem(p, bytes.data(), bytes.size());
    auto it = I.objects.find(a);
    if (it != I.objects.end() && it->second.kind == XpcObject::Listener)
      I.listener_block = p;
    else if (it != I.objects.end() && it->second.kind == XpcObject::Peer)
      I.peer_block = p;
    else
      throw std::runtime_error("unknown XPC connection");
    result = 0;
  } else if (name == "xpc_get_type") {
    auto it = I.objects.find(a);
    bool is_dict =
        it != I.objects.end() && it->second.kind == XpcObject::Dictionary;
    result = cell(m, is_dict ? "xpc_type_dictionary" : "xpc_type_error");
  } else if (name == "xpc_dictionary_create_reply") {
    result = xpc_object(m, XpcObject{XpcObject::Dictionary, {}, {}, {}});
  } else if (name == "xpc_dictionary_get_data") {
    std::string key = Machine::read_cstr(b);
    const auto &dict = dictionary(m, a);
    auto kit = dict.find(key);
    if (kit != dict.end()) {
      const auto &bytes = kit->second;
      uint64_t p = m.scratch_alloc(bytes.size() + 8);
      Machine::write_mem(p, bytes.data(), bytes.size());
      if (c != 0)
        Machine::write_u64(c, bytes.size());
      result = p;
    } else {
      result = 0;
    }
  } else if (name == "xpc_dictionary_set_data") {
    if (d > 4 * 1024 * 1024)
      throw std::runtime_error("XPC data too large");
    std::string key = Machine::read_cstr(b);
    auto data = read_vec(c, static_cast<std::size_t>(d));
    auto it = I.objects.find(a);
    if (it == I.objects.end() || it->second.kind != XpcObject::Dictionary)
      throw std::runtime_error("invalid reply object");
    auto &map = it->second.dict;
    if (map.size() >= 8 && !map.count(key))
      throw std::runtime_error("too many XPC fields");
    map[key] = std::move(data);
    result = 0;
  } else if (name == "xpc_dictionary_send_reply") {
    I.reply = dictionary(m, a);
    I.has_reply = true;
    result = 0;
  } else if (name == "xpc_dictionary_get_value" ||
             name == "xpc_dictionary_get_uint64" ||
             name == "xpc_dictionary_get_string") {
    result = 0;
  } else if (name == "xpc_dictionary_get_audit_token") {
    if (b != 0) {
      std::uint32_t vals[8] = {501, 501, 0, 501, 0, 1234, 0, 0};
      Machine::write_mem(b, vals, sizeof(vals));
    }
    result = 0;
  } else if (name == "audit_token_to_euid") {
    result = 501;
  } else if (name == "audit_token_to_au32") {
    std::uint32_t vals[6] = {501, 501, 0, 501, 0, 1234};
    for (int i = 0; i < 6; ++i)
      if (a_[i] != 0)
        Machine::write_mem(a_[i], &vals[i], 4);
    result = 0;
  } else if (name == "CFDataCreateWithBytesNoCopy") {
    if (c > 4 * 1024 * 1024)
      throw std::runtime_error("CFData too large");
    result = xpc_object(m, XpcObject{XpcObject::Data,
                                     read_vec(b, static_cast<std::size_t>(c)),
                                     {},
                                     {}});
  } else if (name == "CFPropertyListCreateWithData") {
    auto it = I.objects.find(b);
    if (it != I.objects.end() && it->second.kind == XpcObject::Data &&
        it->second.bytes.empty())
      result = 0;
    else
      throw std::runtime_error("nonempty property list unsupported");
  } else if (name == "CFDataGetLength") {
    auto it = I.objects.find(a);
    if (it == I.objects.end() || it->second.kind != XpcObject::Data)
      throw std::runtime_error("invalid CFData");
    result = it->second.bytes.size();
  } else if (name == "CFDataGetBytePtr") {
    auto it = I.objects.find(a);
    if (it == I.objects.end() || it->second.kind != XpcObject::Data)
      throw std::runtime_error("invalid CFData");
    auto bytes = it->second.bytes;
    uint64_t p = m.scratch_alloc(bytes.size());
    Machine::write_mem(p, bytes.data(), bytes.size());
    result = p;
  } else if (name == "CFStringCreateWithCStringNoCopy") {
    result = xpc_object(
        m, XpcObject{XpcObject::String, {}, Machine::read_cstr(b), {}});
  } else if (name == "CFNumberGetTypeID") {
    result = 22;
  } else if (name == "CFStringGetTypeID") {
    result = 7;
  } else if (name == "CFDictionaryGetTypeID") {
    result = 18;
  } else if (name == "CFGetTypeID") {
    auto it = I.objects.find(a);
    result = (it != I.objects.end() && it->second.kind == XpcObject::String)
                 ? 7
                 : 99;
  } else if (name == "CFStringGetCString") {
    auto it = I.objects.find(a);
    if (it == I.objects.end() || it->second.kind != XpcObject::String)
      throw std::runtime_error("invalid CFString");
    std::vector<std::uint8_t> bytes(it->second.str.begin(),
                                    it->second.str.end());
    bytes.push_back(0);
    if (bytes.size() > c) {
      result = 0;
    } else {
      Machine::write_mem(b, bytes.data(), bytes.size());
      result = 1;
    }
  } else if (name == "SecTaskCreateWithAuditToken") {
    result = m.object_alloc(32);
  } else if (name == "SecTaskCopyValueForEntitlement") {
    auto it = I.objects.find(b);
    bool match = it != I.objects.end() &&
                 it->second.kind == XpcObject::String &&
                 (it->second.str == "adi-client" ||
                  it->second.str == "com.apple.private.adid");
    result = match ? xpc_object(m, XpcObject{XpcObject::String, {}, "1", {}})
                   : value(m, "kCFBooleanTrue");
  } else if (name == "proc_pidpath") {
    static const char path[] =
        "/System/Library/PrivateFrameworks/AuthKit.framework/Support/akd";
    std::size_t len = sizeof(path); // '\0' dahil
    if (c < len)
      throw std::runtime_error("pid path buffer too short");
    Machine::write_mem(b, path, len);
    result = len - 1;
  } else if (name == "strtoul") {
    std::string s = Machine::read_cstr(a);
    std::uint32_t base =
        (c == 0) ? 10
                 : (c <= 0xffffffffULL ? static_cast<std::uint32_t>(c) : 0);
    if (base < 2 || base > 36)
      throw std::runtime_error("invalid strtoul base");
    uint64_t n = 0, len = 0;
    for (char ch : s) {
      int digit;
      if (ch >= '0' && ch <= '9')
        digit = ch - '0';
      else if (ch >= 'a' && ch <= 'z')
        digit = ch - 'a' + 10;
      else if (ch >= 'A' && ch <= 'Z')
        digit = ch - 'A' + 10;
      else
        break;
      if (static_cast<std::uint32_t>(digit) >= base)
        break;
      // saturating
      __uint128_t t = static_cast<__uint128_t>(n) * base + digit;
      n = t > ~uint64_t(0) ? ~uint64_t(0)
                                : static_cast<uint64_t>(t);
      len += 1;
    }
    if (b != 0)
      Machine::write_u64(b, a + len);
    result = n;
  } else if (name == "CFURLCreateFromFileSystemRepresentation") {
    if (c > 4096)
      throw std::runtime_error("URL too long");
    auto raw = read_vec(b, static_cast<std::size_t>(c));
    std::string path(raw.begin(), raw.end());
    if (!FileSystem::valid_path(path))
      throw std::runtime_error("invalid URL path");
    result = xpc_object(m, XpcObject{XpcObject::Url, {}, path, {}});
  } else if (name == "CFURLCopyResourcePropertyForKey") {
    auto it = I.objects.find(a);
    if (it == I.objects.end() || it->second.kind != XpcObject::Url)
      throw std::runtime_error("invalid CFURL");
    bool is_dir = m.fs().is_dir(it->second.str);
    // key hücresini bul: value(name)==b olan DATA sembolü.
    std::string key;
    for (const auto &kv : I.cells)
      if (value(m, kv.first) == b) {
        key = kv.first;
        break;
      }
    uint64_t output;
    if (key == "kCFURLIsDirectoryKey")
      output = value(m, is_dir ? "kCFBooleanTrue" : "kCFBooleanFalse");
    else if (key == "kCFURLIsHiddenKey")
      output = value(m, "kCFBooleanFalse");
    else if (key == "kCFURLFileSecurityKey" || key == "kCFURLTypeIdentifierKey")
      output = m.object_alloc(32);
    else {
      out = 0;
      return true;
    }
    Machine::write_u64(c, output);
    result = 1;
  } else if (name == "objc_msgSend") {
    std::string sel = Machine::read_cstr(b);
    if (sel == "processInfo")
      result = m.object_alloc(256);
    else if (sel == "operatingSystem")
      result = 0x1a;
    else if (sel == "isOperatingSystemAtLeastVersion:")
      result = 1;
    else
      throw std::runtime_error("unsupported Objective-C selector");
  } else {
    return false;
  }
  out = result;
  return true;
}

} // namespace adi
