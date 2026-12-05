// adid XPC/CF contract — native port of xpc.rs. Each import is its own handler;
// xpc_imports() maps symbol -> handler address so the GOT is bound directly to
// it (no per-call string dispatch). See import_guard in machine_internal.hpp.
#include "adi/fnv.hpp"
#include "adi/machine_internal.hpp"

#include <cstring>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace adi {

uint64_t xpc_object(Machine &m, XpcObject obj) {
  uint64_t p = m.object_alloc(64);
  m.impl().objects[p] = std::move(obj);
  return p;
}

namespace {
// cells[name] (cell address) — error if missing.
uint64_t cell(Machine &m, const std::string &name) {
  auto it = m.impl().cells.find(name);
  if (it == m.impl().cells.end())
    throw std::runtime_error("missing data import");
  return it->second;
}
uint64_t value(Machine &m, const std::string &name) {
  return Machine::read_u64(cell(m, name));
}
const std::map<std::string, std::vector<std::uint8_t>, std::less<>> &
dictionary(Machine &m, uint64_t p) {
  auto it = m.impl().objects.find(p);
  if (it == m.impl().objects.end() || it->second.kind != XpcObject::Dictionary)
    throw std::runtime_error("invalid XPC dictionary");
  return it->second.dict;
}
std::vector<std::uint8_t> read_vec(uint64_t addr, std::size_t n) {
  std::vector<std::uint8_t> v(n);
  if (n)
    Machine::read_mem(addr, v.data(), n);
  return v;
}

// --- per-import handlers (bodies unchanged from the old xpc_call chain) ---
uint64_t x_mach_service(Machine &m, const uint64_t[6]) {
  return xpc_object(m, XpcObject{XpcObject::Listener, {}, {}, {}});
}
uint64_t x_set_event_handler(Machine &m, const uint64_t a[6]) {
  auto &I = m.impl();
  auto bytes = read_vec(a[1], 48);
  uint64_t p = m.object_alloc(48);
  Machine::write_mem(p, bytes.data(), bytes.size());
  auto it = I.objects.find(a[0]);
  if (it != I.objects.end() && it->second.kind == XpcObject::Listener)
    I.listener_block = p;
  else if (it != I.objects.end() && it->second.kind == XpcObject::Peer)
    I.peer_block = p;
  else
    throw std::runtime_error("unknown XPC connection");
  return 0;
}
uint64_t x_get_type(Machine &m, const uint64_t a[6]) {
  auto &I = m.impl();
  auto it = I.objects.find(a[0]);
  bool is_dict =
      it != I.objects.end() && it->second.kind == XpcObject::Dictionary;
  return cell(m, is_dict ? "xpc_type_dictionary" : "xpc_type_error");
}
uint64_t x_create_reply(Machine &m, const uint64_t[6]) {
  return xpc_object(m, XpcObject{XpcObject::Dictionary, {}, {}, {}});
}
uint64_t x_get_data(Machine &m, const uint64_t a[6]) {
  std::string_view key = Machine::read_cstr_view(a[1]);
  const auto &dict = dictionary(m, a[0]);
  auto kit = dict.find(key);
  if (kit == dict.end())
    return 0;
  const auto &bytes = kit->second;
  uint64_t p = m.scratch_alloc(bytes.size() + 8);
  Machine::write_mem(p, bytes.data(), bytes.size());
  if (a[2] != 0)
    Machine::write_u64(a[2], bytes.size());
  return p;
}
uint64_t x_set_data(Machine &m, const uint64_t a[6]) {
  if (a[3] > 4 * 1024 * 1024)
    throw std::runtime_error("XPC data too large");
  std::string_view key = Machine::read_cstr_view(a[1]);
  auto data = read_vec(a[2], static_cast<std::size_t>(a[3]));
  auto &I = m.impl();
  auto it = I.objects.find(a[0]);
  if (it == I.objects.end() || it->second.kind != XpcObject::Dictionary)
    throw std::runtime_error("invalid reply object");
  auto &map = it->second.dict;
  if (map.size() >= 8 && !map.count(key))
    throw std::runtime_error("too many XPC fields");
  map[std::string(key)] = std::move(data); // one owning copy for the node key
  return 0;
}
uint64_t x_send_reply(Machine &m, const uint64_t a[6]) {
  auto &I = m.impl();
  I.reply = dictionary(m, a[0]);
  I.has_reply = true;
  return 0;
}
uint64_t x_zero(Machine &, const uint64_t[6]) { return 0; }
uint64_t x_get_audit_token(Machine &, const uint64_t a[6]) {
  if (a[1] != 0) {
    std::uint32_t vals[8] = {501, 501, 0, 501, 0, 1234, 0, 0};
    Machine::write_mem(a[1], vals, sizeof(vals));
  }
  return 0;
}
uint64_t x_euid(Machine &, const uint64_t[6]) { return 501; }
uint64_t x_au32(Machine &, const uint64_t a[6]) {
  std::uint32_t vals[6] = {501, 501, 0, 501, 0, 1234};
  for (int i = 0; i < 6; ++i)
    if (a[i] != 0)
      Machine::write_mem(a[i], &vals[i], 4);
  return 0;
}
uint64_t x_cfdata_create(Machine &m, const uint64_t a[6]) {
  if (a[2] > 4 * 1024 * 1024)
    throw std::runtime_error("CFData too large");
  return xpc_object(m, XpcObject{XpcObject::Data,
                                 read_vec(a[1], static_cast<std::size_t>(a[2])),
                                 {},
                                 {}});
}
uint64_t x_plist(Machine &m, const uint64_t a[6]) {
  auto &I = m.impl();
  auto it = I.objects.find(a[1]);
  if (it != I.objects.end() && it->second.kind == XpcObject::Data &&
      it->second.bytes.empty())
    return 0;
  throw std::runtime_error("nonempty property list unsupported");
}
uint64_t x_cfdata_len(Machine &m, const uint64_t a[6]) {
  auto &I = m.impl();
  auto it = I.objects.find(a[0]);
  if (it == I.objects.end() || it->second.kind != XpcObject::Data)
    throw std::runtime_error("invalid CFData");
  return it->second.bytes.size();
}
uint64_t x_cfdata_ptr(Machine &m, const uint64_t a[6]) {
  auto &I = m.impl();
  auto it = I.objects.find(a[0]);
  if (it == I.objects.end() || it->second.kind != XpcObject::Data)
    throw std::runtime_error("invalid CFData");
  auto bytes = it->second.bytes;
  uint64_t p = m.scratch_alloc(bytes.size());
  Machine::write_mem(p, bytes.data(), bytes.size());
  return p;
}
uint64_t x_cfstr_create(Machine &m, const uint64_t a[6]) {
  return xpc_object(
      m, XpcObject{XpcObject::String, {}, Machine::read_cstr(a[1]), {}});
}
uint64_t x_num_typeid(Machine &, const uint64_t[6]) { return 22; }
uint64_t x_str_typeid(Machine &, const uint64_t[6]) { return 7; }
uint64_t x_dict_typeid(Machine &, const uint64_t[6]) { return 18; }
uint64_t x_gettypeid(Machine &m, const uint64_t a[6]) {
  auto &I = m.impl();
  auto it = I.objects.find(a[0]);
  return (it != I.objects.end() && it->second.kind == XpcObject::String) ? 7
                                                                         : 99;
}
uint64_t x_getcstring(Machine &m, const uint64_t a[6]) {
  auto &I = m.impl();
  auto it = I.objects.find(a[0]);
  if (it == I.objects.end() || it->second.kind != XpcObject::String)
    throw std::runtime_error("invalid CFString");
  std::vector<std::uint8_t> bytes(it->second.str.begin(), it->second.str.end());
  bytes.push_back(0);
  if (bytes.size() > a[2])
    return 0;
  Machine::write_mem(a[1], bytes.data(), bytes.size());
  return 1;
}
uint64_t x_sectask_create(Machine &m, const uint64_t[6]) {
  return m.object_alloc(32);
}
uint64_t x_sectask_ent(Machine &m, const uint64_t a[6]) {
  auto &I = m.impl();
  auto it = I.objects.find(a[1]);
  bool match = false;
  if (it != I.objects.end() && it->second.kind == XpcObject::String) {
    switch (fnv1a_hash(it->second.str)) {
    case "adi-client"_fh:
    case "com.apple.private.adid"_fh:
      match = true;
      break;
    default:
      break;
    }
  }
  return match ? xpc_object(m, XpcObject{XpcObject::String, {}, "1", {}})
               : value(m, "kCFBooleanTrue");
}
uint64_t x_proc_pidpath(Machine &, const uint64_t a[6]) {
  static const char path[] =
      "/System/Library/PrivateFrameworks/AuthKit.framework/Support/akd";
  std::size_t len = sizeof(path); // includes '\0'
  if (a[2] < len)
    throw std::runtime_error("pid path buffer too short");
  Machine::write_mem(a[1], path, len);
  return len - 1;
}
uint64_t x_strtoul(Machine &, const uint64_t a[6]) {
  std::string_view s = Machine::read_cstr_view(a[0]);
  std::uint32_t base =
      (a[2] == 0) ? 10
                  : (a[2] <= 0xffffffffULL ? static_cast<std::uint32_t>(a[2])
                                           : 0);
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
    __uint128_t t = static_cast<__uint128_t>(n) * base + digit; // saturating
    n = t > ~uint64_t(0) ? ~uint64_t(0) : static_cast<uint64_t>(t);
    len += 1;
  }
  if (a[1] != 0)
    Machine::write_u64(a[1], a[0] + len);
  return n;
}
uint64_t x_cfurl_create(Machine &m, const uint64_t a[6]) {
  if (a[2] > 4096)
    throw std::runtime_error("URL too long");
  auto raw = read_vec(a[1], static_cast<std::size_t>(a[2]));
  std::string path(raw.begin(), raw.end());
  if (!FileSystem::valid_path(path))
    throw std::runtime_error("invalid URL path");
  return xpc_object(m, XpcObject{XpcObject::Url, {}, path, {}});
}
uint64_t x_cfurl_copyprop(Machine &m, const uint64_t a[6]) {
  auto &I = m.impl();
  auto it = I.objects.find(a[0]);
  if (it == I.objects.end() || it->second.kind != XpcObject::Url)
    throw std::runtime_error("invalid CFURL");
  bool is_dir = m.fs().is_dir(it->second.str);
  // find the key cell: the DATA symbol whose value(name) == a[1].
  std::string key;
  for (const auto &kv : I.cells)
    if (value(m, kv.first) == a[1]) {
      key = kv.first;
      break;
    }
  uint64_t output;
  switch (fnv1a_hash(key)) {
  case "kCFURLIsDirectoryKey"_fh:
    output = value(m, is_dir ? "kCFBooleanTrue" : "kCFBooleanFalse");
    break;
  case "kCFURLIsHiddenKey"_fh:
    output = value(m, "kCFBooleanFalse");
    break;
  case "kCFURLFileSecurityKey"_fh:
  case "kCFURLTypeIdentifierKey"_fh:
    output = m.object_alloc(32);
    break;
  default:
    return 0;
  }
  Machine::write_u64(a[2], output);
  return 1;
}
uint64_t x_objc_msgsend(Machine &m, const uint64_t a[6]) {
  std::string_view sel = Machine::read_cstr_view(a[1]);
  switch (fnv1a_hash(sel)) {
  case "processInfo"_fh:
    return m.object_alloc(256);
  case "operatingSystem"_fh:
    return 0x1a;
  case "isOperatingSystemAtLeastVersion:"_fh:
    return 1;
  default:
    throw std::runtime_error("unsupported Objective-C selector");
  }
}
} // namespace

const std::map<std::string, uint64_t> &xpc_imports() {
  static const std::map<std::string, uint64_t> t = {
      {"xpc_connection_create_mach_service", import_entry<x_mach_service>()},
      {"xpc_connection_set_event_handler", import_entry<x_set_event_handler>()},
      {"xpc_get_type", import_entry<x_get_type>()},
      {"xpc_dictionary_create_reply", import_entry<x_create_reply>()},
      {"xpc_dictionary_get_data", import_entry<x_get_data>()},
      {"xpc_dictionary_set_data", import_entry<x_set_data>()},
      {"xpc_dictionary_send_reply", import_entry<x_send_reply>()},
      {"xpc_dictionary_get_value", import_entry<x_zero>()},
      {"xpc_dictionary_get_uint64", import_entry<x_zero>()},
      {"xpc_dictionary_get_string", import_entry<x_zero>()},
      {"xpc_dictionary_get_audit_token", import_entry<x_get_audit_token>()},
      {"audit_token_to_euid", import_entry<x_euid>()},
      {"audit_token_to_au32", import_entry<x_au32>()},
      {"CFDataCreateWithBytesNoCopy", import_entry<x_cfdata_create>()},
      {"CFPropertyListCreateWithData", import_entry<x_plist>()},
      {"CFDataGetLength", import_entry<x_cfdata_len>()},
      {"CFDataGetBytePtr", import_entry<x_cfdata_ptr>()},
      {"CFStringCreateWithCStringNoCopy", import_entry<x_cfstr_create>()},
      {"CFNumberGetTypeID", import_entry<x_num_typeid>()},
      {"CFStringGetTypeID", import_entry<x_str_typeid>()},
      {"CFDictionaryGetTypeID", import_entry<x_dict_typeid>()},
      {"CFGetTypeID", import_entry<x_gettypeid>()},
      {"CFStringGetCString", import_entry<x_getcstring>()},
      {"SecTaskCreateWithAuditToken", import_entry<x_sectask_create>()},
      {"SecTaskCopyValueForEntitlement", import_entry<x_sectask_ent>()},
      {"proc_pidpath", import_entry<x_proc_pidpath>()},
      {"strtoul", import_entry<x_strtoul>()},
      {"CFURLCreateFromFileSystemRepresentation", import_entry<x_cfurl_create>()},
      {"CFURLCopyResourcePropertyForKey", import_entry<x_cfurl_copyprop>()},
      {"objc_msgSend", import_entry<x_objc_msgsend>()},
  };
  return t;
}
} // namespace adi
