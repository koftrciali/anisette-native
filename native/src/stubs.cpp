// Native OS/CoreFoundation stubs. Each import is its own function; the GOT
// holds that function's address directly (no per-call string dispatch, no
// switch, no trampoline). stub_imports() exposes name -> address so the loader
// binds each symbol straight to its handler. Guest and host share the System V
// AMD64 calling convention, so the guest calls these as plain C functions.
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
  int e = m.fs().stat(Machine::read_cstr(a[0]), b);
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
  int e = m.fs().mkdir(Machine::read_cstr(a[0]));
  return e ? fail(m, e) : 0;
}
uint64_t h_unlink(Machine &m, const uint64_t a[6]) {
  int e = m.fs().unlink(Machine::read_cstr(a[0]));
  return e ? fail(m, e) : 0;
}
uint64_t h_chmod(Machine &m, const uint64_t a[6]) {
  return m.fs().exists(Machine::read_cstr(a[0])) ? 0 : fail(m, 2);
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
  std::string key = Machine::read_cstr(a[0]), v;
  if (key == "HOME")
    v = "/Users/aditest\0";
  else if (key == "USER")
    v = "aditest\0";
  else if (key == "TMPDIR")
    v = "/tmp/\0";
  else
    return 0;
  // std::string assignment from a C string omits its terminator; append it.
  v.push_back('\0');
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

// Thin per-import entry the GOT points at directly. `H` is a compile-time
// template argument, so each instantiation is its own function (its own
// address) and the compiler inlines H into it: no runtime dispatch.
template <uint64_t (*H)(Machine &, const uint64_t *)>
uint64_t guard(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
               uint64_t a5) {
  Machine &m = *active_machine();
  const uint64_t a[6] = {a0, a1, a2, a3, a4, a5};
  try {
    return H(m, a);
  } catch (const std::exception &e) {
    guest_fault(std::string("native import: ") + e.what());
  }
  return 0;
}

template <uint64_t (*H)(Machine &, const uint64_t *)> uint64_t entry() {
  return reinterpret_cast<uint64_t>(&guard<H>);
}
} // namespace

// "error" symbol (errno cell), bound directly too.
uint64_t stub_error_entry() { return entry<h_error>(); }

// name -> direct handler address (bound into the GOT by import_address()).
const std::map<std::string, uint64_t> &stub_imports() {
  static const std::map<std::string, uint64_t> t = {
      {"lstat$INODE64", entry<h_stat>()},
      {"stat$INODE64", entry<h_stat>()},
      {"fstat$INODE64", entry<h_fstat>()},
      {"statfs$INODE64", entry<h_statfs>()},
      {"mkdir", entry<h_mkdir>()},
      {"unlink", entry<h_unlink>()},
      {"chmod", entry<h_chmod>()},
      {"gethostuuid", entry<h_gethostuuid>()},
      {"getenv", entry<h_getenv>()},
      {"arc4random", entry<h_arc4random>()},
      {"getpid", entry<h_getpid>()},
      {"getuid", entry<h_getuid>()},
      {"umask", entry<h_umask>()},
      {"kqueue", entry<h_kqueue>()},
      {"sysconf", entry<h_sysconf>()},
      {"sysctlbyname", entry<h_sysctlbyname>()},
      {"mmap", entry<h_mmap>()},
      {"munmap", entry<h_free>()},
      {"free", entry<h_free>()},
      {"gettimeofday", entry<h_gettimeofday>()},
      {"malloc", entry<h_malloc>()},
      {"os_transaction_create", entry<h_obj64>()},
      {"CFFileDescriptorCreate", entry<h_obj64>()},
      {"CFFileDescriptorCreateRunLoopSource", entry<h_obj64>()},
      {"CFRunLoopGetMain", entry<h_obj32>()},
      {"CFRunLoopGetCurrent", entry<h_obj32>()},
      {"CFFileSecuritySetMode", entry<h_one>()},
      {"CSBackupSetItemExcluded", entry<h_one>()},
      {"CFURLSetResourcePropertyForKey", entry<h_one>()},
      // no-op group (return 0)
      {"fchmod", entry<h_zero>()},
      {"fcntl", entry<h_zero>()},
      {"lockf", entry<h_zero>()},
      {"notify_post", entry<h_zero>()},
      {"CFErrorGetCode", entry<h_zero>()},
      {"CFErrorGetDomain", entry<h_zero>()},
      {"CSBackupIsItemExcluded", entry<h_zero>()},
      {"os_release", entry<h_zero>()},
      {"pthread_set_qos_class_self_np", entry<h_zero>()},
      {"ptrace", entry<h_zero>()},
      {"sched_yield", entry<h_zero>()},
      {"os_log_type_enabled", entry<h_zero>()},
      {"os_log_impl", entry<h_zero>()},
      {"xpc_connection_set_target_queue", entry<h_zero>()},
      {"xpc_connection_activate", entry<h_zero>()},
      {"xpc_connection_resume", entry<h_zero>()},
      {"xpc_connection_cancel", entry<h_zero>()},
      {"xpc_transaction_begin", entry<h_zero>()},
      {"xpc_transaction_end", entry<h_zero>()},
      {"xpc_release", entry<h_zero>()},
      {"kevent", entry<h_zero>()},
      {"signal", entry<h_zero>()},
      {"CFRunLoopAddSource", entry<h_zero>()},
      {"CFFileDescriptorEnableCallBacks", entry<h_zero>()},
      {"CFRelease", entry<h_zero>()},
      {"pthread_rwlock_init", entry<h_zero>()},
      {"pthread_rwlock_rdlock", entry<h_zero>()},
      {"pthread_rwlock_wrlock", entry<h_zero>()},
      {"pthread_rwlock_unlock", entry<h_zero>()},
      {"pthread_rwlock_destroy", entry<h_zero>()},
  };
  return t;
}
} // namespace adi
