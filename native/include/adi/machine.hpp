#pragma once
// Native çalışan adid makinesi: Mach-O'yu yükler, bilinen importları doğrudan
// native GOT fonksiyonlarına, bilinmeyenleri fallback trampoline'e bağlar, %gs
// ayarlar, adid'i boot eder, XPC üzerinden ADI komutlarını
// (is_provisioned/request_otp/routing) çalıştırır.
// crates/adi-macos/src/{runtime,adi,xpc,stubs,state}.rs native portu.
//
// Bellek modeli: segmentler ve sabit bölgeler guest VA == host VA olacak
// şekilde mmap(MAP_FIXED) edilir; dolayısıyla bir guest adresi doğrudan geçerli
// bir host işaretçisidir ve read_mem/write_mem birer memcpy'dir.
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "adi/filesystem.hpp"
#include "adi/heap.hpp"
#include "adi/macho.hpp"

namespace adi {

struct Checkpoint;

class Machine {
public:
  explicit Machine(const Binary &binary); // yükler + direct GOT + %gs
  ~Machine();
  Machine(const Machine &) = delete;
  Machine &operator=(const Machine &) = delete;

  // --- yüksek seviye (adi.cpp) ---
  // adi.pb state'ini FS'e yükler + host_uuid'i ayarlar (boot'tan ÖNCE
  // çağrılır).
  void load_state(const std::array<std::uint8_t, 16> &host_uuid, FileSystem fs);
  void boot(); // entry -> runloop -> sentetik XPC peer
  Checkpoint checkpoint();
  void restore(const Checkpoint &checkpoint);
  void switch_device(const Checkpoint &checkpoint,
                     const std::array<std::uint8_t, 16> &host_uuid,
                     FileSystem fs);
  bool is_machine_provisioned(); // OP_IS_PROVISIONED (dsid -2)
  uint64_t routing();            // OP_GET_ROUTING
  std::vector<std::uint8_t>
  start_provisioning(const std::vector<std::uint8_t> &spim);
  void finish_provisioning(const std::vector<std::uint8_t> &ptm,
                           const std::vector<std::uint8_t> &tk);
  void cancel_provisioning();
  void set_routing(std::uint64_t routing);
  // (mid, otp) ham baytlar — OP_REQUEST_OTP. MD-M=base64(mid), MD=base64(otp).
  std::pair<std::vector<std::uint8_t>, std::vector<std::uint8_t>> request_otp();
  // 2FA doğrulama kodu (OFFLINE) — OP_GEN_2FA_CODE. ds_id = HESABIN gerçek DSID'si
  // (DSID=-2 generic DEĞİL). Makine o DSID için provision/sync edilmiş olmalı; aksi
  // halde ADI hata döndürür. Dönen: u32 kod (ör. 6 haneli doğrulama kodu).
  std::uint32_t generate_2fa_code(std::int64_t ds_id);

  // --- import handler yardımcıları (stubs.cpp ve xpc.cpp bunları kullanır) ---
  // Guest belleği doğrudan erişilebilir (MAP_FIXED). Hata sınır-dışı erişimde
  // std::runtime_error fırlatır.
  static uint64_t read_u64(uint64_t addr);
  static void write_u64(uint64_t addr, uint64_t value);
  static void read_mem(uint64_t addr, void *dst, std::size_t n);
  static void write_mem(uint64_t addr, const void *src, std::size_t n);
  static std::string read_cstr(uint64_t addr, std::size_t max = 4096);
  // Zero-copy view into guest memory; valid for the duration of the call
  // (guest VA == host VA, memory stable). Use when the string is only read
  // or hashed, never stored. read_cstr() owns a copy for when storage is
  // needed.
  static std::string_view read_cstr_view(uint64_t addr,
                                         std::size_t max = 4096);

  // Arena ayırıcılar (bump). scratch: geçici; object: XPC/CF nesne tutamakları.
  uint64_t scratch_alloc(uint64_t size);
  uint64_t object_alloc(uint64_t size);

  Heap &heap();
  FileSystem &fs();

  uint64_t
  errno_cell() const; // errno'nun guest adresi ("error" importu bunu döndürür)
  uint64_t set_errno(int code); // errno hücresine yazar, u64::MAX (-1) döndürür
  const std::array<std::uint8_t, 16> &host_uuid() const;

  void stop_runloop(); // CFRunLoopRun -> boot sürücüsüne longjmp

  // xpc.cpp ve adi.cpp'nin eriştiği iç durum (pimpl).
  struct Impl;
  Impl &impl();

private:
  std::unique_ptr<Impl> impl_;
};

// Post-boot, cihazsız temel durum. Üye ayrıntıları uygulama içindir.
struct Checkpoint {
  struct Data;
  std::shared_ptr<const Data> data;

private:
  explicit Checkpoint(std::shared_ptr<const Data> d) : data(std::move(d)) {}
  friend class Machine;
};

// OS/CoreFoundation import handlers (stubs.cpp). Each import is a distinct
// native function; the GOT is bound straight to its address (no per-call
// string dispatch). stub_imports(): symbol name -> handler address.
// stub_error_entry(): the "error" (errno cell) handler address.
#include <map>
const std::map<std::string, uint64_t> &stub_imports();
uint64_t stub_error_entry();

} // namespace adi
