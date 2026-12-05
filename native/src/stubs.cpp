// Native OS/CoreFoundation stubs. Each import is its own function; the GOT
// holds that function's address directly (no per-call string dispatch, no
// switch, no trampoline). stub_imports() exposes name -> address so the loader
// binds each symbol straight to its handler. Guest and host share the System V
// AMD64 calling convention, so the guest calls these as plain C functions.
#include "adi/fnv.hpp"
#include "adi/machine_internal.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <limits>
#include <map>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

namespace adi {
namespace {
uint64_t fail(Machine &m, int e) { return m.set_errno(e); }
void random_bytes(void *dst, std::size_t n) {
  std::ifstream f("/dev/urandom", std::ios::binary);
  if (f && f.read(static_cast<char *>(dst), static_cast<std::streamsize>(n)))
    return;
  std::random_device rd;
  auto *p = static_cast<std::uint8_t *>(dst);
  for (std::size_t i = 0; i < n; ++i)
    p[i] = static_cast<std::uint8_t>(rd());
}

// --- per-import handlers (bodies unchanged from the old stubs_call chain) ---
uint64_t h_error(Machine &m, const uint64_t[6]) { return m.errno_cell(); }
uint64_t h_stat(Machine &m, const uint64_t a[6]) {
  std::array<std::uint8_t, 144> b{};
  int e = m.fs().stat(Machine::read_cstr_view(a[0]), b);
  if (e)
    return fail(m, e);
  Machine::write_mem(a[1], b.data(), b.size());
  return 0;
}
uint64_t h_fstat(Machine &m, const uint64_t a[6]) {
  std::array<std::uint8_t, 144> b{};
  int e = m.fs().stat_fd(a[0], b);
  if (e)
    return fail(m, e);
  Machine::write_mem(a[1], b.data(), b.size());
  return 0;
}
uint64_t h_statfs(Machine &m, const uint64_t a[6]) {
  std::array<std::uint8_t, 2168> b{};
  std::uint32_t v = 0x1000003;
  std::memcpy(b.data(), &v, 4);
  Machine::write_mem(a[1], b.data(), b.size());
  return 0;
}
uint64_t h_mkdir(Machine &m, const uint64_t a[6]) {
  int e = m.fs().mkdir(Machine::read_cstr_view(a[0]));
  return e ? fail(m, e) : 0;
}
uint64_t h_unlink(Machine &m, const uint64_t a[6]) {
  int e = m.fs().unlink(Machine::read_cstr_view(a[0]));
  return e ? fail(m, e) : 0;
}
uint64_t h_chmod(Machine &m, const uint64_t a[6]) {
  return m.fs().exists(Machine::read_cstr_view(a[0])) ? 0 : fail(m, 2);
}
uint64_t h_zero(Machine &, const uint64_t[6]) { return 0; }
uint64_t h_one(Machine &, const uint64_t[6]) { return 1; }
uint64_t h_obj64(Machine &m, const uint64_t[6]) { return m.object_alloc(64); }
uint64_t h_obj32(Machine &m, const uint64_t[6]) { return m.object_alloc(32); }
uint64_t h_gethostuuid(Machine &m, const uint64_t a[6]) {
  auto &u = m.host_uuid();
  Machine::write_mem(a[0], u.data(), u.size());
  return 0;
}
uint64_t h_getenv(Machine &m, const uint64_t a[6]) {
  std::string_view key = Machine::read_cstr_view(a[0]);
  std::string v;
  switch (fnv1a_hash(key)) {
  case "HOME"_fh:
    v = "/Users/aditest";
    break;
  case "USER"_fh:
    v = "aditest";
    break;
  case "TMPDIR"_fh:
    v = "/tmp/";
    break;
  default:
    return 0;
  }
  v.push_back('\0'); // NUL terminator the guest expects
  auto p = m.scratch_alloc(v.size());
  Machine::write_mem(p, v.data(), v.size());
  return p;
}
uint64_t h_arc4random(Machine &, const uint64_t[6]) {
  std::uint32_t v;
  random_bytes(&v, sizeof(v));
  return v;
}
uint64_t h_getpid(Machine &, const uint64_t[6]) { return 4242; }
uint64_t h_getuid(Machine &, const uint64_t[6]) { return 501; }
uint64_t h_umask(Machine &, const uint64_t[6]) { return 0022; }
uint64_t h_kqueue(Machine &, const uint64_t[6]) { return 0x34; }
uint64_t h_sysconf(Machine &, const uint64_t[6]) { return 4096; }
uint64_t h_sysctlbyname(Machine &, const uint64_t a[6]) {
  if (a[1] && a[2]) {
    auto n = std::min<uint64_t>(Machine::read_u64(a[2]), 8);
    std::array<std::uint8_t, 8> z{};
    if (n)
      Machine::write_mem(a[1], z.data(), n);
  }
  return 0;
}
uint64_t h_mmap(Machine &m, const uint64_t a[6]) {
  if (a[1] > std::numeric_limits<uint64_t>::max() - 4095)
    return m.set_errno(12);
  auto n = (a[1] + 4095) & ~uint64_t(4095);
  uint64_t p = 0;
  std::string error;
  if (!m.heap().allocate(n, 4096, p, error))
    return m.set_errno(12);
  std::vector<std::uint8_t> z(static_cast<std::size_t>(n));
  if (n)
    Machine::write_mem(p, z.data(), z.size());
  return p;
}
uint64_t h_free(Machine &m, const uint64_t a[6]) {
  std::string error;
  if (!m.heap().release(a[0], error))
    return m.set_errno(22);
  return 0;
}
uint64_t h_gettimeofday(Machine &, const uint64_t a[6]) {
  if (a[0]) {
    auto now = std::chrono::system_clock::now().time_since_epoch();
    auto sec = std::chrono::duration_cast<std::chrono::seconds>(now);
    auto usec = std::chrono::duration_cast<std::chrono::microseconds>(now - sec);
    Machine::write_u64(a[0], static_cast<uint64_t>(sec.count()));
    Machine::write_u64(a[0] + 8, static_cast<uint64_t>(usec.count()));
  }
  return 0;
}
uint64_t h_malloc(Machine &m, const uint64_t a[6]) {
  uint64_t address = 0;
  std::string error;
  if (!m.heap().allocate(a[0], 16, address, error))
    return 0;
  return address;
}

} // namespace

// "error" symbol (errno cell), bound directly too.
uint64_t stub_error_entry() { return import_entry<h_error>(); }

// name -> direct handler address (bound into the GOT by import_address()).
const std::map<std::string, uint64_t> &stub_imports() {
  static const std::map<std::string, uint64_t> t = {
      {"lstat$INODE64", import_entry<h_stat>()},
      {"stat$INODE64", import_entry<h_stat>()},
      {"fstat$INODE64", import_entry<h_fstat>()},
      {"statfs$INODE64", import_entry<h_statfs>()},
      {"mkdir", import_entry<h_mkdir>()},
      {"unlink", import_entry<h_unlink>()},
      {"chmod", import_entry<h_chmod>()},
      {"gethostuuid", import_entry<h_gethostuuid>()},
      {"getenv", import_entry<h_getenv>()},
      {"arc4random", import_entry<h_arc4random>()},
      {"getpid", import_entry<h_getpid>()},
      {"getuid", import_entry<h_getuid>()},
      {"umask", import_entry<h_umask>()},
      {"kqueue", import_entry<h_kqueue>()},
      {"sysconf", import_entry<h_sysconf>()},
      {"sysctlbyname", import_entry<h_sysctlbyname>()},
      {"mmap", import_entry<h_mmap>()},
      {"munmap", import_entry<h_free>()},
      {"free", import_entry<h_free>()},
      {"gettimeofday", import_entry<h_gettimeofday>()},
      {"malloc", import_entry<h_malloc>()},
      {"os_transaction_create", import_entry<h_obj64>()},
      {"CFFileDescriptorCreate", import_entry<h_obj64>()},
      {"CFFileDescriptorCreateRunLoopSource", import_entry<h_obj64>()},
      {"CFRunLoopGetMain", import_entry<h_obj32>()},
      {"CFRunLoopGetCurrent", import_entry<h_obj32>()},
      {"CFFileSecuritySetMode", import_entry<h_one>()},
      {"CSBackupSetItemExcluded", import_entry<h_one>()},
      {"CFURLSetResourcePropertyForKey", import_entry<h_one>()},
      // no-op group (return 0)
      {"fchmod", import_entry<h_zero>()},
      {"fcntl", import_entry<h_zero>()},
      {"lockf", import_entry<h_zero>()},
      {"notify_post", import_entry<h_zero>()},
      {"CFErrorGetCode", import_entry<h_zero>()},
      {"CFErrorGetDomain", import_entry<h_zero>()},
      {"CSBackupIsItemExcluded", import_entry<h_zero>()},
      {"os_release", import_entry<h_zero>()},
      {"pthread_set_qos_class_self_np", import_entry<h_zero>()},
      {"ptrace", import_entry<h_zero>()},
      {"sched_yield", import_entry<h_zero>()},
      {"os_log_type_enabled", import_entry<h_zero>()},
      {"os_log_impl", import_entry<h_zero>()},
      {"xpc_connection_set_target_queue", import_entry<h_zero>()},
      {"xpc_connection_activate", import_entry<h_zero>()},
      {"xpc_connection_resume", import_entry<h_zero>()},
      {"xpc_connection_cancel", import_entry<h_zero>()},
      {"xpc_transaction_begin", import_entry<h_zero>()},
      {"xpc_transaction_end", import_entry<h_zero>()},
      {"xpc_release", import_entry<h_zero>()},
      {"kevent", import_entry<h_zero>()},
      {"signal", import_entry<h_zero>()},
      {"CFRunLoopAddSource", import_entry<h_zero>()},
      {"CFFileDescriptorEnableCallBacks", import_entry<h_zero>()},
      {"CFRelease", import_entry<h_zero>()},
      {"pthread_rwlock_init", import_entry<h_zero>()},
      {"pthread_rwlock_rdlock", import_entry<h_zero>()},
      {"pthread_rwlock_wrlock", import_entry<h_zero>()},
      {"pthread_rwlock_unlock", import_entry<h_zero>()},
      {"pthread_rwlock_destroy", import_entry<h_zero>()},
  };
  return t;
}
} // namespace adi
