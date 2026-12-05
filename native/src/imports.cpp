// Mach-O GOT entries point directly at these native import functions.
#include "adi/fnv.hpp"
#include "adi/machine_internal.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>

namespace adi {
namespace imports {

#define IMPORT_ARGS                                                            \
  [[maybe_unused]] uint64_t a0, [[maybe_unused]] uint64_t a1,                  \
      [[maybe_unused]] uint64_t a2, [[maybe_unused]] uint64_t a3,              \
      [[maybe_unused]] uint64_t a4, [[maybe_unused]] uint64_t a5

uint64_t chkstk_darwin(IMPORT_ARGS) {
  (void)a0;
  (void)a1;
  (void)a2;
  (void)a3;
  (void)a4;
  (void)a5;
  return 0;
}

uint64_t open(IMPORT_ARGS) {
  Machine *machine = active_machine();
  uint64_t fd = 0;
  int error = machine->fs().open(Machine::read_cstr_view(a0), a1, fd);
  (void)a2;
  (void)a3;
  (void)a4;
  (void)a5;
  return error ? machine->set_errno(error) : fd;
}

uint64_t close(IMPORT_ARGS) {
  Machine *machine = active_machine();
  int error = machine->fs().close(a0);
  return error ? machine->set_errno(error) : 0;
}

uint64_t read(IMPORT_ARGS) {
  Machine *machine = active_machine();
  std::vector<std::uint8_t> bytes;
  auto length =
      static_cast<std::size_t>(std::min<uint64_t>(a2, 4 * 1024 * 1024));
  int error = machine->fs().read(a0, length, bytes);
  if (error)
    return machine->set_errno(error);
  if (!bytes.empty())
    Machine::write_mem(a1, bytes.data(), bytes.size());
  return bytes.size();
}

uint64_t write(IMPORT_ARGS) {
  Machine *machine = active_machine();
  if (a2 > 1024 * 1024)
    return machine->set_errno(28);
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(a2));
  if (!bytes.empty())
    Machine::read_mem(a1, bytes.data(), bytes.size());
  std::size_t written = 0;
  int error = machine->fs().write(a0, bytes.data(), bytes.size(), written);
  return error ? machine->set_errno(error) : written;
}

uint64_t ftruncate(IMPORT_ARGS) {
  Machine *machine = active_machine();
  int error = a1 > std::numeric_limits<std::size_t>::max()
                  ? 28
                  : machine->fs().truncate(a0, static_cast<std::size_t>(a1));
  return error ? machine->set_errno(error) : 0;
}

uint64_t runloop_run(IMPORT_ARGS) {
  (void)a0;
  (void)a1;
  (void)a2;
  (void)a3;
  (void)a4;
  (void)a5;
  active_machine()->stop_runloop();
  return 0;
}

uint64_t error_cell(IMPORT_ARGS) {
  (void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;
  return active_machine()->errno_cell();
}

#undef IMPORT_ARGS
} // namespace imports

uint64_t import_address(const std::string &name) {
#define ADDRESS(key, fn)                                                       \
  { key, reinterpret_cast<uint64_t>(&imports::fn) }
  // Only the real direct syscalls stay here; OS/CF stubs come from
  // stub_imports() and XPC/CF objects from xpc_imports(), each already a
  // direct handler address.
  static const std::map<std::string, uint64_t> functions = {
      ADDRESS("chkstk_darwin", chkstk_darwin),
      ADDRESS("close", close),
      ADDRESS("ftruncate", ftruncate),
      ADDRESS("open", open),
      ADDRESS("read", read),
      ADDRESS("write", write),
  };
#undef ADDRESS
  switch (fnv1a_hash(name)) {
  case "error"_fh:
    return stub_error_entry();
  case "CFRunLoopRun"_fh:
    return reinterpret_cast<uint64_t>(&imports::runloop_run);
  default:
    break;
  }
  static const std::set<std::string> supported = {
      "arc4random",
      "chmod",
      "close",
      "fchmod",
      "fcntl",
      "free",
      "fstat$INODE64",
      "ftruncate",
      "getenv",
      "gethostuuid",
      "getpid",
      "gettimeofday",
      "getuid",
      "kqueue",
      "kevent",
      "lockf",
      "lstat$INODE64",
      "malloc",
      "mkdir",
      "mmap",
      "munmap",
      "notify_post",
      "open",
      "os_log_impl",
      "os_log_type_enabled",
      "os_release",
      "os_transaction_create",
      "pthread_rwlock_destroy",
      "pthread_rwlock_init",
      "pthread_rwlock_rdlock",
      "pthread_rwlock_unlock",
      "pthread_rwlock_wrlock",
      "pthread_set_qos_class_self_np",
      "ptrace",
      "read",
      "sched_yield",
      "signal",
      "statfs$INODE64",
      "sysconf",
      "sysctlbyname",
      "umask",
      "unlink",
      "write",
      "xpc_connection_activate",
      "xpc_connection_cancel",
      "xpc_connection_resume",
      "xpc_connection_set_target_queue",
      "xpc_release",
      "xpc_transaction_begin",
      "xpc_transaction_end",
      "CFErrorGetCode",
      "CFErrorGetDomain",
      "CFFileDescriptorCreate",
      "CFFileDescriptorCreateRunLoopSource",
      "CFFileDescriptorEnableCallBacks",
      "CFFileSecuritySetMode",
      "CFRunLoopAddSource",
      "CFRunLoopGetCurrent",
      "CFRunLoopGetMain",
      "CFRelease",
      "CFURLSetResourcePropertyForKey",
      "CSBackupIsItemExcluded",
      "CSBackupSetItemExcluded",
      "audit_token_to_au32",
      "audit_token_to_euid",
      "CFDataCreateWithBytesNoCopy",
      "CFDataGetBytePtr",
      "CFDataGetLength",
      "CFDictionaryGetTypeID",
      "CFGetTypeID",
      "CFNumberGetTypeID",
      "CFPropertyListCreateWithData",
      "CFStringCreateWithCStringNoCopy",
      "CFStringGetCString",
      "CFStringGetTypeID",
      "CFURLCopyResourcePropertyForKey",
      "CFURLCreateFromFileSystemRepresentation",
      "SecTaskCopyValueForEntitlement",
      "SecTaskCreateWithAuditToken",
      "proc_pidpath",
      "strtoul",
      "xpc_connection_create_mach_service",
      "xpc_connection_set_event_handler",
      "xpc_dictionary_create_reply",
      "xpc_dictionary_get_audit_token",
      "xpc_dictionary_get_data",
      "xpc_dictionary_send_reply",
      "xpc_dictionary_set_data",
      "xpc_get_type",
      "chkstk_darwin"};
  if (!supported.count(name))
    return 0;
  const auto &stubs = stub_imports();
  auto s = stubs.find(name);
  if (s != stubs.end())
    return s->second;
  const auto &xpcs = xpc_imports();
  auto x = xpcs.find(name);
  if (x != xpcs.end())
    return x->second;
  auto found = functions.find(name);
  return found == functions.end() ? 0 : found->second;
}
} // namespace adi
