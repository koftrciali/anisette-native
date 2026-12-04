#include "adi/machine.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <limits>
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
} // namespace

bool stubs_call(Machine &m, const std::string &name, const uint64_t a[6],
                uint64_t &out) {
  auto &fs = m.fs();
  if (name == "error") {
    out = m.errno_cell();
    return true;
  }
  if (name == "lstat$INODE64" || name == "stat$INODE64" ||
      name == "fstat$INODE64") {
    std::array<std::uint8_t, 144> b{};
    int e;
    if (name == "fstat$INODE64")
      e = fs.stat_fd(a[0], b);
    else
      e = fs.stat(Machine::read_cstr(a[0]), b);
    if (e)
      out = fail(m, e);
    else {
      Machine::write_mem(a[1], b.data(), b.size());
      out = 0;
    }
    return true;
  }
  if (name == "statfs$INODE64") {
    std::array<std::uint8_t, 2168> b{};
    std::uint32_t v = 0x1000003;
    std::memcpy(b.data(), &v, 4);
    Machine::write_mem(a[1], b.data(), b.size());
    out = 0;
    return true;
  }
  if (name == "mkdir") {
    int e = fs.mkdir(Machine::read_cstr(a[0]));
    out = e ? fail(m, e) : 0;
    return true;
  }
  if (name == "unlink") {
    int e = fs.unlink(Machine::read_cstr(a[0]));
    out = e ? fail(m, e) : 0;
    return true;
  }
  if (name == "chmod") {
    out = fs.exists(Machine::read_cstr(a[0])) ? 0 : fail(m, 2);
    return true;
  }
  if (name == "fchmod" || name == "fcntl" || name == "lockf" ||
      name == "notify_post" || name == "CFErrorGetCode" ||
      name == "CFErrorGetDomain" || name == "CSBackupIsItemExcluded") {
    out = 0;
    return true;
  }
  if (name == "CFFileSecuritySetMode" || name == "CSBackupSetItemExcluded" ||
      name == "CFURLSetResourcePropertyForKey") {
    out = 1;
    return true;
  }
  if (name == "NSVersionOfRunTimeLibrary") {
    out = 0x100000000ULL;
    return true;
  }
  if (name == "gethostuuid") {
    auto &u = m.host_uuid();
    Machine::write_mem(a[0], u.data(), u.size());
    out = 0;
    return true;
  }
  if (name == "getenv") {
    std::string key = Machine::read_cstr(a[0]), v;
    if (key == "HOME")
      v = "/Users/aditest\0";
    else if (key == "USER")
      v = "aditest\0";
    else if (key == "TMPDIR")
      v = "/tmp/\0";
    else {
      out = 0;
      return true;
    }
    // std::string assignment from a C string omits its terminator; append it
    // explicitly.
    v.push_back('\0');
    auto p = m.scratch_alloc(v.size());
    Machine::write_mem(p, v.data(), v.size());
    out = p;
    return true;
  }
  if (name == "os_transaction_create" || name == "CFFileDescriptorCreate" ||
      name == "CFFileDescriptorCreateRunLoopSource") {
    out = m.object_alloc(64);
    return true;
  }
  if (name == "os_release" || name == "pthread_set_qos_class_self_np" ||
      name == "ptrace" || name == "sched_yield" ||
      name == "os_log_type_enabled" || name == "os_log_impl" ||
      name == "xpc_connection_set_target_queue" ||
      name == "xpc_connection_activate" || name == "xpc_connection_resume" ||
      name == "xpc_connection_cancel" || name == "xpc_transaction_begin" ||
      name == "xpc_transaction_end" || name == "xpc_release" ||
      name == "kevent" || name == "signal" || name == "CFRunLoopAddSource" ||
      name == "CFFileDescriptorEnableCallBacks" || name == "CFRelease") {
    out = 0;
    return true;
  }
  if (name == "arc4random") {
    std::uint32_t v;
    random_bytes(&v, sizeof(v));
    out = v;
    return true;
  }
  if (name == "arc4random_buf") {
    if (a[1] > (16 * 1024 * 1024)) {
      out = m.set_errno(22);
      return true;
    }
    std::vector<std::uint8_t> b(static_cast<std::size_t>(a[1]));
    if (!b.empty()) {
      random_bytes(b.data(), b.size());
      Machine::write_mem(a[0], b.data(), b.size());
    }
    out = 0;
    return true;
  }
  if (name == "getpid") {
    out = 4242;
    return true;
  }
  if (name == "getuid") {
    out = 501;
    return true;
  }
  if (name == "umask") {
    out = 0022;
    return true;
  }
  if (name == "kqueue") {
    out = 0x34;
    return true;
  }
  if (name == "sysconf") {
    out = 4096;
    return true;
  }
  if (name == "sysctlbyname") {
    if (a[1] && a[2]) {
      auto n = std::min<uint64_t>(Machine::read_u64(a[2]), 8);
      std::array<std::uint8_t, 8> z{};
      if (n)
        Machine::write_mem(a[1], z.data(), n);
    }
    out = 0;
    return true;
  }
  if (name == "mmap") {
    if (a[1] > std::numeric_limits<uint64_t>::max() - 4095) {
      out = m.set_errno(12);
      return true;
    }
    auto n = (a[1] + 4095) & ~uint64_t(4095);
    uint64_t p = 0;
    std::string error;
    if (!m.heap().allocate(n, 4096, p, error)) {
      out = m.set_errno(12);
      return true;
    }
    std::vector<std::uint8_t> z(static_cast<std::size_t>(n));
    if (n)
      Machine::write_mem(p, z.data(), z.size());
    out = p;
    return true;
  }
  if (name == "munmap" || name == "free") {
    std::string error;
    if (!m.heap().release(a[0], error)) {
      out = m.set_errno(22);
      return true;
    }
    out = 0;
    return true;
  }
  if (name == "gettimeofday") {
    if (a[0]) {
      auto now = std::chrono::system_clock::now().time_since_epoch();
      auto sec = std::chrono::duration_cast<std::chrono::seconds>(now);
      auto usec =
          std::chrono::duration_cast<std::chrono::microseconds>(now - sec);
      Machine::write_u64(a[0], static_cast<uint64_t>(sec.count()));
      Machine::write_u64(a[0] + 8, static_cast<uint64_t>(usec.count()));
    }
    out = 0;
    return true;
  }
  if (name == "malloc") {
    uint64_t address = 0;
    std::string error;
    if (!m.heap().allocate(a[0], 16, address, error)) {
      out = 0;
      return true;
    }
    out = address;
    return true;
  }
  if (name == "pthread_rwlock_init" || name == "pthread_rwlock_rdlock" ||
      name == "pthread_rwlock_wrlock" || name == "pthread_rwlock_unlock" ||
      name == "pthread_rwlock_destroy") {
    out = 0;
    return true;
  }
  if (name == "CFRunLoopGetMain" || name == "CFRunLoopGetCurrent") {
    out = m.object_alloc(32);
    return true;
  }
  return false;
}
} // namespace adi
