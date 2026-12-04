// Mach-O GOT entries point directly at these native import functions.
#include "adi/machine_internal.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>

namespace adi {
namespace imports {
namespace {
uint64_t run_xpc(const char *name, uint64_t a0, uint64_t a1, uint64_t a2,
                 uint64_t a3, uint64_t a4, uint64_t a5) {
  Machine *machine = active_machine();
  uint64_t args[6] = {a0, a1, a2, a3, a4, a5};
  uint64_t result = 0;
  try {
    if (!xpc_call(*machine, name, args, result))
      guest_fault(std::string("unhandled XPC import: ") + name);
  } catch (const std::exception &error) {
    guest_fault(std::string(name) + ": " + error.what());
  }
  return result;
}
} // namespace

#define IMPORT_ARGS                                                            \
  [[maybe_unused]] uint64_t a0, [[maybe_unused]] uint64_t a1,                  \
      [[maybe_unused]] uint64_t a2, [[maybe_unused]] uint64_t a3,              \
      [[maybe_unused]] uint64_t a4, [[maybe_unused]] uint64_t a5
#define XPC(fn, symbol)                                                        \
  uint64_t fn(IMPORT_ARGS) { return run_xpc(symbol, a0, a1, a2, a3, a4, a5); }

XPC(audit_token_to_au32, "audit_token_to_au32")
XPC(audit_token_to_euid, "audit_token_to_euid")
XPC(proc_pidpath, "proc_pidpath")
XPC(strtoul, "strtoul")

XPC(CFDataCreateWithBytesNoCopy, "CFDataCreateWithBytesNoCopy")
XPC(CFDataGetBytePtr, "CFDataGetBytePtr")
XPC(CFDataGetLength, "CFDataGetLength")
XPC(CFDictionaryGetTypeID, "CFDictionaryGetTypeID")
XPC(CFDictionaryGetValue, "CFDictionaryGetValue")
XPC(CFGetTypeID, "CFGetTypeID")
XPC(CFNumberGetTypeID, "CFNumberGetTypeID")
XPC(CFNumberGetValue, "CFNumberGetValue")
XPC(CFPropertyListCreateWithData, "CFPropertyListCreateWithData")
XPC(CFStringCreateWithCStringNoCopy, "CFStringCreateWithCStringNoCopy")
XPC(CFStringGetCString, "CFStringGetCString")
XPC(CFStringGetTypeID, "CFStringGetTypeID")
XPC(CFURLCopyResourcePropertyForKey, "CFURLCopyResourcePropertyForKey")
XPC(CFURLCreateFromFileSystemRepresentation,
    "CFURLCreateFromFileSystemRepresentation")
XPC(SecTaskCopyValueForEntitlement, "SecTaskCopyValueForEntitlement")
XPC(SecTaskCreateWithAuditToken, "SecTaskCreateWithAuditToken")
XPC(xpc_connection_create_mach_service, "xpc_connection_create_mach_service")
XPC(xpc_connection_set_event_handler, "xpc_connection_set_event_handler")
XPC(xpc_dictionary_create_reply, "xpc_dictionary_create_reply")
XPC(xpc_dictionary_get_audit_token, "xpc_dictionary_get_audit_token")
XPC(xpc_dictionary_get_data, "xpc_dictionary_get_data")
XPC(xpc_dictionary_send_reply, "xpc_dictionary_send_reply")
XPC(xpc_dictionary_set_data, "xpc_dictionary_set_data")
XPC(xpc_get_type, "xpc_get_type")
XPC(objc_msgSend, "objc_msgSend")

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
  int error = machine->fs().open(Machine::read_cstr(a0), a1, fd);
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
#undef XPC
} // namespace imports

uint64_t import_address(const std::string &name) {
#define ADDRESS(key, fn)                                                       \
  { key, reinterpret_cast<uint64_t>(&imports::fn) }
  static const std::map<std::string, uint64_t> functions = {
      ADDRESS("chkstk_darwin", chkstk_darwin),
      ADDRESS("audit_token_to_au32", audit_token_to_au32),
      ADDRESS("audit_token_to_euid", audit_token_to_euid),
      ADDRESS("close", close),
      ADDRESS("ftruncate", ftruncate),
      ADDRESS("open", open),
      ADDRESS("proc_pidpath", proc_pidpath),
      ADDRESS("read", read),
      ADDRESS("strtoul", strtoul),
      ADDRESS("write", write),
      ADDRESS("CFDataCreateWithBytesNoCopy", CFDataCreateWithBytesNoCopy),
      ADDRESS("CFDataGetBytePtr", CFDataGetBytePtr),
      ADDRESS("CFDataGetLength", CFDataGetLength),
      ADDRESS("CFDictionaryGetTypeID", CFDictionaryGetTypeID),
      ADDRESS("CFDictionaryGetValue", CFDictionaryGetValue),
      ADDRESS("CFGetTypeID", CFGetTypeID),
      ADDRESS("CFNumberGetTypeID", CFNumberGetTypeID),
      ADDRESS("CFNumberGetValue", CFNumberGetValue),
      ADDRESS("CFPropertyListCreateWithData", CFPropertyListCreateWithData),
      ADDRESS("CFStringCreateWithCStringNoCopy",
              CFStringCreateWithCStringNoCopy),
      ADDRESS("CFStringGetCString", CFStringGetCString),
      ADDRESS("CFStringGetTypeID", CFStringGetTypeID),
      ADDRESS("CFURLCopyResourcePropertyForKey",
              CFURLCopyResourcePropertyForKey),
      ADDRESS("CFURLCreateFromFileSystemRepresentation",
              CFURLCreateFromFileSystemRepresentation),
      ADDRESS("SecTaskCopyValueForEntitlement", SecTaskCopyValueForEntitlement),
      ADDRESS("SecTaskCreateWithAuditToken", SecTaskCreateWithAuditToken),
      ADDRESS("xpc_connection_create_mach_service",
              xpc_connection_create_mach_service),
      ADDRESS("xpc_connection_set_event_handler",
              xpc_connection_set_event_handler),
      ADDRESS("xpc_dictionary_create_reply", xpc_dictionary_create_reply),
      ADDRESS("xpc_dictionary_get_audit_token", xpc_dictionary_get_audit_token),
      ADDRESS("xpc_dictionary_get_data", xpc_dictionary_get_data),
      ADDRESS("xpc_dictionary_send_reply", xpc_dictionary_send_reply),
      ADDRESS("xpc_dictionary_set_data", xpc_dictionary_set_data),
      ADDRESS("xpc_get_type", xpc_get_type),
      ADDRESS("objc_msgSend", objc_msgSend),
  };
#undef ADDRESS
  if (name == "error")
    return stub_error_entry();
  if (name == "CFRunLoopRun")
    return reinterpret_cast<uint64_t>(&imports::runloop_run);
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
  auto found = functions.find(name);
  return found == functions.end() ? 0 : found->second;
}
} // namespace adi
