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
uint64_t run_stub(const char *name, uint64_t a0, uint64_t a1, uint64_t a2,
                  uint64_t a3, uint64_t a4, uint64_t a5) {
  Machine *machine = active_machine();
  uint64_t args[6] = {a0, a1, a2, a3, a4, a5};
  uint64_t result = 0;
  try {
    if (!stubs_call(*machine, name, args, result))
      guest_fault(std::string("unhandled native import: ") + name);
  } catch (const std::exception &error) {
    guest_fault(std::string(name) + ": " + error.what());
  }
  return result;
}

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
#define STUB(fn, symbol)                                                       \
  uint64_t fn(IMPORT_ARGS) { return run_stub(symbol, a0, a1, a2, a3, a4, a5); }
#define XPC(fn, symbol)                                                        \
  uint64_t fn(IMPORT_ARGS) { return run_xpc(symbol, a0, a1, a2, a3, a4, a5); }

STUB(abort_import, "abort")
STUB(dyld_stub_binder, "dyld_stub_binder")
STUB(arc4random, "arc4random")
STUB(arc4random_uniform, "arc4random_uniform")
XPC(audit_token_to_au32, "audit_token_to_au32")
XPC(audit_token_to_euid, "audit_token_to_euid")
STUB(chmod, "chmod")
STUB(dispatch_once, "dispatch_once")
STUB(fchmod, "fchmod")
STUB(fcntl, "fcntl")
STUB(free, "free")
STUB(fstat_INODE64, "fstat$INODE64")
STUB(getenv, "getenv")
STUB(gethostuuid, "gethostuuid")
STUB(getpid, "getpid")
STUB(gettimeofday, "gettimeofday")
STUB(getuid, "getuid")
STUB(kqueue, "kqueue")
STUB(kevent, "kevent")
STUB(lockf, "lockf")
STUB(lstat_INODE64, "lstat$INODE64")
STUB(malloc, "malloc")
STUB(mkdir, "mkdir")
STUB(mmap, "mmap")
STUB(munmap, "munmap")
STUB(notify_post, "notify_post")
STUB(os_log_impl, "os_log_impl")
STUB(os_log_type_enabled, "os_log_type_enabled")
STUB(os_release, "os_release")
STUB(os_transaction_create, "os_transaction_create")
XPC(proc_pidpath, "proc_pidpath")
STUB(pthread_rwlock_destroy, "pthread_rwlock_destroy")
STUB(pthread_rwlock_init, "pthread_rwlock_init")
STUB(pthread_rwlock_rdlock, "pthread_rwlock_rdlock")
STUB(pthread_rwlock_unlock, "pthread_rwlock_unlock")
STUB(pthread_rwlock_wrlock, "pthread_rwlock_wrlock")
STUB(pthread_set_qos_class_self_np, "pthread_set_qos_class_self_np")
STUB(ptrace, "ptrace")
STUB(sched_yield, "sched_yield")
STUB(signal, "signal")
STUB(statfs_INODE64, "statfs$INODE64")
STUB(strnlen, "strnlen")
XPC(strtoul, "strtoul")
STUB(sysconf, "sysconf")
STUB(sysctlbyname, "sysctlbyname")
STUB(time, "time")
STUB(umask, "umask")
STUB(unlink, "unlink")

STUB(CFErrorGetCode, "CFErrorGetCode")
STUB(CFErrorGetDomain, "CFErrorGetDomain")
STUB(CFFileDescriptorCreate, "CFFileDescriptorCreate")
STUB(CFFileDescriptorCreateRunLoopSource, "CFFileDescriptorCreateRunLoopSource")
STUB(CFFileDescriptorEnableCallBacks, "CFFileDescriptorEnableCallBacks")
STUB(CFFileDescriptorGetNativeDescriptor, "CFFileDescriptorGetNativeDescriptor")
STUB(CFFileDescriptorInvalidate, "CFFileDescriptorInvalidate")
STUB(CFFileSecuritySetMode, "CFFileSecuritySetMode")
STUB(CFRunLoopAddSource, "CFRunLoopAddSource")
STUB(CFRunLoopGetCurrent, "CFRunLoopGetCurrent")
STUB(CFRunLoopGetMain, "CFRunLoopGetMain")
XPC(CFDataCreateWithBytesNoCopy, "CFDataCreateWithBytesNoCopy")
XPC(CFDataGetBytePtr, "CFDataGetBytePtr")
XPC(CFDataGetLength, "CFDataGetLength")
XPC(CFDictionaryGetTypeID, "CFDictionaryGetTypeID")
XPC(CFDictionaryGetValue, "CFDictionaryGetValue")
STUB(CFRelease, "CFRelease")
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
STUB(CFURLSetResourcePropertyForKey, "CFURLSetResourcePropertyForKey")
STUB(CSBackupIsItemExcluded, "CSBackupIsItemExcluded")
STUB(CSBackupSetItemExcluded, "CSBackupSetItemExcluded")
STUB(IOConnectCallStructMethod, "IOConnectCallStructMethod")
STUB(IOIteratorNext, "IOIteratorNext")
STUB(IOMainPort, "IOMainPort")
STUB(IOObjectRelease, "IOObjectRelease")
STUB(IOServiceGetMatchingServices, "IOServiceGetMatchingServices")
STUB(IOServiceMatching, "IOServiceMatching")
STUB(IOServiceOpen, "IOServiceOpen")
XPC(SecTaskCopyValueForEntitlement, "SecTaskCopyValueForEntitlement")
XPC(SecTaskCreateWithAuditToken, "SecTaskCreateWithAuditToken")
STUB(xpc_connection_activate, "xpc_connection_activate")
STUB(xpc_connection_cancel, "xpc_connection_cancel")
STUB(xpc_connection_resume, "xpc_connection_resume")
STUB(xpc_connection_set_target_queue, "xpc_connection_set_target_queue")
STUB(xpc_release, "xpc_release")
STUB(xpc_transaction_begin, "xpc_transaction_begin")
STUB(xpc_transaction_end, "xpc_transaction_end")
XPC(xpc_connection_create_mach_service, "xpc_connection_create_mach_service")
XPC(xpc_connection_set_event_handler, "xpc_connection_set_event_handler")
XPC(xpc_dictionary_create_reply, "xpc_dictionary_create_reply")
XPC(xpc_dictionary_get_audit_token, "xpc_dictionary_get_audit_token")
XPC(xpc_dictionary_get_data, "xpc_dictionary_get_data")
XPC(xpc_dictionary_send_reply, "xpc_dictionary_send_reply")
XPC(xpc_dictionary_set_data, "xpc_dictionary_set_data")
XPC(xpc_get_type, "xpc_get_type")
STUB(stack_chk_fail, "stack_chk_fail")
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
  return run_stub("error", a0, a1, a2, a3, a4, a5);
}

#undef IMPORT_ARGS
#undef STUB
#undef XPC
} // namespace imports

uint64_t import_address(const std::string &name) {
#define ADDRESS(key, fn)                                                       \
  { key, reinterpret_cast<uint64_t>(&imports::fn) }
  static const std::map<std::string, uint64_t> functions = {
      ADDRESS("abort", abort_import),
      ADDRESS("chkstk_darwin", chkstk_darwin),
      ADDRESS("dyld_stub_binder", dyld_stub_binder),
      ADDRESS("arc4random", arc4random),
      ADDRESS("arc4random_uniform", arc4random_uniform),
      ADDRESS("audit_token_to_au32", audit_token_to_au32),
      ADDRESS("audit_token_to_euid", audit_token_to_euid),
      ADDRESS("chmod", chmod),
      ADDRESS("close", close),
      ADDRESS("dispatch_once", dispatch_once),
      ADDRESS("fchmod", fchmod),
      ADDRESS("fcntl", fcntl),
      ADDRESS("free", free),
      ADDRESS("fstat$INODE64", fstat_INODE64),
      ADDRESS("ftruncate", ftruncate),
      ADDRESS("getenv", getenv),
      ADDRESS("gethostuuid", gethostuuid),
      ADDRESS("getpid", getpid),
      ADDRESS("gettimeofday", gettimeofday),
      ADDRESS("getuid", getuid),
      ADDRESS("kqueue", kqueue),
      ADDRESS("kevent", kevent),
      ADDRESS("lockf", lockf),
      ADDRESS("lstat$INODE64", lstat_INODE64),
      ADDRESS("malloc", malloc),
      ADDRESS("mkdir", mkdir),
      ADDRESS("mmap", mmap),
      ADDRESS("munmap", munmap),
      ADDRESS("notify_post", notify_post),
      ADDRESS("open", open),
      ADDRESS("os_log_impl", os_log_impl),
      ADDRESS("os_log_type_enabled", os_log_type_enabled),
      ADDRESS("os_release", os_release),
      ADDRESS("os_transaction_create", os_transaction_create),
      ADDRESS("proc_pidpath", proc_pidpath),
      ADDRESS("pthread_rwlock_destroy", pthread_rwlock_destroy),
      ADDRESS("pthread_rwlock_init", pthread_rwlock_init),
      ADDRESS("pthread_rwlock_rdlock", pthread_rwlock_rdlock),
      ADDRESS("pthread_rwlock_unlock", pthread_rwlock_unlock),
      ADDRESS("pthread_rwlock_wrlock", pthread_rwlock_wrlock),
      ADDRESS("pthread_set_qos_class_self_np", pthread_set_qos_class_self_np),
      ADDRESS("ptrace", ptrace),
      ADDRESS("read", read),
      ADDRESS("sched_yield", sched_yield),
      ADDRESS("signal", signal),
      ADDRESS("statfs$INODE64", statfs_INODE64),
      ADDRESS("strnlen", strnlen),
      ADDRESS("strtoul", strtoul),
      ADDRESS("sysconf", sysconf),
      ADDRESS("sysctlbyname", sysctlbyname),
      ADDRESS("time", time),
      ADDRESS("umask", umask),
      ADDRESS("unlink", unlink),
      ADDRESS("write", write),
      ADDRESS("xpc_connection_activate", xpc_connection_activate),
      ADDRESS("xpc_connection_cancel", xpc_connection_cancel),
      ADDRESS("xpc_connection_resume", xpc_connection_resume),
      ADDRESS("xpc_connection_set_target_queue",
              xpc_connection_set_target_queue),
      ADDRESS("xpc_release", xpc_release),
      ADDRESS("xpc_transaction_begin", xpc_transaction_begin),
      ADDRESS("xpc_transaction_end", xpc_transaction_end),
      ADDRESS("CFErrorGetCode", CFErrorGetCode),
      ADDRESS("CFErrorGetDomain", CFErrorGetDomain),
      ADDRESS("CFFileDescriptorCreate", CFFileDescriptorCreate),
      ADDRESS("CFFileDescriptorCreateRunLoopSource",
              CFFileDescriptorCreateRunLoopSource),
      ADDRESS("CFFileDescriptorEnableCallBacks",
              CFFileDescriptorEnableCallBacks),
      ADDRESS("CFFileDescriptorGetNativeDescriptor",
              CFFileDescriptorGetNativeDescriptor),
      ADDRESS("CFFileDescriptorInvalidate", CFFileDescriptorInvalidate),
      ADDRESS("CFFileSecuritySetMode", CFFileSecuritySetMode),
      ADDRESS("CFRunLoopAddSource", CFRunLoopAddSource),
      ADDRESS("CFRunLoopGetCurrent", CFRunLoopGetCurrent),
      ADDRESS("CFRunLoopGetMain", CFRunLoopGetMain),
      ADDRESS("CFDataCreateWithBytesNoCopy", CFDataCreateWithBytesNoCopy),
      ADDRESS("CFDataGetBytePtr", CFDataGetBytePtr),
      ADDRESS("CFDataGetLength", CFDataGetLength),
      ADDRESS("CFDictionaryGetTypeID", CFDictionaryGetTypeID),
      ADDRESS("CFDictionaryGetValue", CFDictionaryGetValue),
      ADDRESS("CFRelease", CFRelease),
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
      ADDRESS("CFURLSetResourcePropertyForKey", CFURLSetResourcePropertyForKey),
      ADDRESS("CSBackupIsItemExcluded", CSBackupIsItemExcluded),
      ADDRESS("CSBackupSetItemExcluded", CSBackupSetItemExcluded),
      ADDRESS("IOConnectCallStructMethod", IOConnectCallStructMethod),
      ADDRESS("IOIteratorNext", IOIteratorNext),
      ADDRESS("IOMainPort", IOMainPort),
      ADDRESS("IOObjectRelease", IOObjectRelease),
      ADDRESS("IOServiceGetMatchingServices", IOServiceGetMatchingServices),
      ADDRESS("IOServiceMatching", IOServiceMatching),
      ADDRESS("IOServiceOpen", IOServiceOpen),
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
      ADDRESS("stack_chk_fail", stack_chk_fail),
      ADDRESS("objc_msgSend", objc_msgSend),
  };
#undef ADDRESS
  if (name == "error")
    return reinterpret_cast<uint64_t>(&imports::error_cell);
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
  auto found = functions.find(name);
  return found == functions.end() ? 0 : found->second;
}
} // namespace adi
