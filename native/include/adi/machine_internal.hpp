#pragma once
// Machine'in İÇ durumu — yalnız machine.cpp / xpc.cpp / adi.cpp kullanır.
// runtime.rs::Env + Runtime + xpc.rs::Object native karşılığı.
#include <csetjmp>
#include <cstdint>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "adi/filesystem.hpp"
#include "adi/heap.hpp"
#include "adi/machine.hpp"
#include "adi/macho.hpp"

namespace adi {

namespace detail {
std::vector<std::uint8_t>
provisioning_start_body(const std::vector<std::uint8_t> &spim);
std::vector<std::uint8_t>
provisioning_finish_body(std::uint32_t session,
                         const std::vector<std::uint8_t> &ptm,
                         const std::vector<std::uint8_t> &tk);
std::vector<std::uint8_t> provisioning_session_body(std::uint32_t session);
std::vector<std::uint8_t>
set_routing_body(std::uint64_t routing);
} // namespace detail

// runtime.rs bellek yerleşimi (birebir adresler).
constexpr uint64_t REG_RETURN = 0x40000000ull;
constexpr uint64_t REG_HEAP = 0x40010000ull;
constexpr uint64_t REG_HEAP_SIZE = 0x01000000ull;
constexpr uint64_t REG_STACK = 0x50000000ull;
constexpr uint64_t REG_STACK_SIZE = 0x00200000ull;
constexpr uint64_t REG_STUB = 0x60000000ull;
constexpr uint64_t REG_STUB_SIZE = 0x20000ull;
constexpr uint64_t REG_DATA = 0x60020000ull;
constexpr uint64_t REG_SCRATCH = 0x60040000ull;
constexpr uint64_t REG_OBJECT = 0x60080000ull;
constexpr uint64_t REG_ARENA_SIZE = 0x40000ull;
constexpr uint64_t REG_DATA_SIZE = 0x20000ull;
constexpr uint64_t STUB_SLOT = 32;
constexpr uint64_t ENTRY_ADDR = 0x100030eb0ull; // adid main

// xpc.rs::Object
struct XpcObject {
  enum Kind { Data, Listener, Peer, Dictionary, String, Url } kind;
  std::vector<std::uint8_t> bytes;                       // Data
  std::string str;                                       // String / Url
  std::map<std::string, std::vector<std::uint8_t>, std::less<>>
      dict; // Dictionary
};

struct Machine::Impl {
  const Binary *binary = nullptr;
  std::vector<std::pair<uint64_t, std::size_t>> maps; // dtor munmap
  std::vector<std::string> fallback_imports;

  std::map<std::string, uint64_t> cells; // DATA_SYMBOLS isim -> hücre adresi

  std::unique_ptr<Heap> heap;
  FileSystem fs;

  uint64_t scratch_cur = REG_SCRATCH,
           scratch_end = REG_SCRATCH + REG_ARENA_SIZE;
  uint64_t object_cur = REG_OBJECT, object_end = REG_OBJECT + REG_ARENA_SIZE;
  // Monotonic high-water marks for the bump arenas (never lowered by restore),
  // so restore() copies back only the touched prefix of each 256 KiB arena.
  uint64_t scratch_hwm = REG_SCRATCH, object_hwm = REG_OBJECT;
  uint64_t errno_cell = 0;
  std::array<std::uint8_t, 16> host_uuid{};
  std::uint32_t prov_session = 0;

  bool runloop = false;
  uint64_t listener_block = 0; // 0 = yok
  uint64_t peer_block = 0;

  bool has_reply = false;
  std::map<std::string, std::vector<std::uint8_t>, std::less<>> reply;
  std::map<uint64_t, XpcObject> objects;

  std::jmp_buf boot_jmp;
};

struct Checkpoint::Data {
  // Yazılabilir guest belleğinin tam içeriği (base -> bytes): HEAP + OBJECT +
  // SCRATCH + __DATA + __DATA_CONST. Sadece __DATA'yı geri yüklemek yetmiyor:
  // bayat heap içeriği kümülatif drift'e yol açıp ~19 switch sonra guest'i
  // çökertiyordu. Tam içerik geri yükleme 500+ switch'te kararlı (~1.3ms).
  std::vector<std::pair<uint64_t, std::vector<std::uint8_t>>> regions;
  Heap heap;
  uint64_t scratch_cur = REG_SCRATCH;
  uint64_t object_cur = REG_OBJECT;
  uint64_t errno_cell = 0;
  uint64_t listener_block = 0;
  uint64_t peer_block = 0;
  std::map<uint64_t, XpcObject> objects;
};

// xpc.cpp
uint64_t xpc_object(Machine &m,
                    XpcObject obj); // nesne tahsis + kayıt, adres döner

// --- guest çağrı primitifi (machine.cpp) ---
// Bir guest fonksiyonunu native çağırır. Normal dönerse ESC_NORMAL;
// CFRunLoopRun longjmp'lerse ESC_RUNLOOP; tanımsız import/hata ise ESC_FAULT
// (mesaj guest_fault_msg).
enum GuestEscape { ESC_NORMAL = 0, ESC_RUNLOOP = 1, ESC_FAULT = 2 };
int invoke_guest(uint64_t addr, uint64_t a0, uint64_t a1);
[[noreturn]] void guest_fault(const std::string &msg);
const std::string &guest_fault_msg();
Machine *active_machine();
uint64_t import_address(const std::string &name);

// XPC/CF import handlers (xpc.cpp): symbol name -> handler address.
const std::map<std::string, uint64_t> &xpc_imports();

// Shared GOT entry wrapper. Binds an import handler DIRECTLY into the GOT: `H`
// is a compile-time template argument, so each instantiation is its own
// function (its own address) with H inlined -- a guest call lands in the
// handler with no string dispatch, no switch, no trampoline. Guest and host
// share the System V AMD64 ABI, so the direct call is valid.
using ImportHandler = uint64_t (*)(Machine &, const uint64_t *);
template <ImportHandler H>
uint64_t import_guard(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                      uint64_t a4, uint64_t a5) {
  Machine &m = *active_machine();
  const uint64_t a[6] = {a0, a1, a2, a3, a4, a5};
  try {
    return H(m, a);
  } catch (const std::exception &e) {
    guest_fault(std::string("native import: ") + e.what());
  }
  return 0;
}
template <ImportHandler H> uint64_t import_entry() {
  return reinterpret_cast<uint64_t>(&import_guard<H>);
}

} // namespace adi
