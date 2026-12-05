// In-process Mach-O loader + direct import GOT + unknown-import fallback.
// runtime.rs (Env/Runtime/import) native portu.
#include "adi/fnv.hpp"
#include "adi/machine_internal.hpp"

#include <sys/mman.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>

namespace adi {

// runtime.rs DATA_SYMBOLS (trimmed).
static const char *kDataSymbols[] = {
    "stack_chk_guard",
    "kCFAllocatorDefault",
    "kCFBooleanFalse",
    "kCFBooleanTrue",
    "kCFErrorDomainOSStatus",
    "kCFURLFileSecurityKey",
    "kCFURLIsDirectoryKey",
    "kCFURLIsHiddenKey",
    "kCFURLTypeIdentifierKey",
    "kUTTypePlainText",
    "kCFAllocatorNull",
    "kCFRunLoopCommonModes",
    "NSConcreteGlobalBlock",
    "NSConcreteStackBlock",
    "CFConstantStringClassReference",
    "dispatch_main_q",
    "os_log_default",
    "mach_task_self_",
    "xpc_type_dictionary",
    "xpc_type_error",
    "xpc_error_connection_invalid",
};
static bool is_data_symbol(const std::string &n) {
  for (const char *s : kDataSymbols)
    if (n == s)
      return true;
  return false;
}

// --- guest çağrı primitifi + fallback import durumu ---
static Machine *g_active = nullptr;
static std::jmp_buf g_escape;
static std::string g_fault_msg;

Machine *active_machine() { return g_active; }
const std::string &guest_fault_msg() { return g_fault_msg; }

void guest_fault(const std::string &msg) {
  g_fault_msg = msg;
  std::longjmp(g_escape, ESC_FAULT);
}

int invoke_guest(uint64_t addr, uint64_t a0, uint64_t a1) {
  std::jmp_buf saved;
  std::memcpy(&saved, &g_escape,
              sizeof(std::jmp_buf)); // iç içe çağrı güvenliği
  int code = setjmp(g_escape);
  if (code == 0) {
    auto fn = reinterpret_cast<uint64_t (*)(uint64_t, uint64_t)>(addr);
    fn(a0, a1);
    code = ESC_NORMAL;
  }
  std::memcpy(&g_escape, &saved, sizeof(std::jmp_buf));
  return code;
}

extern "C" uint64_t adi_dispatch(uint64_t index, uint64_t, uint64_t, uint64_t,
                                 uint64_t, uint64_t, uint64_t) {
  Machine *machine = active_machine();
  const auto &fallbacks = machine->impl().fallback_imports;
  if (index >= fallbacks.size())
    guest_fault("invalid fallback import index");
  guest_fault("unimplemented import: " + fallbacks[index]);
}

extern "C" void adi_shim();
__asm__(".text\n"
        ".globl adi_shim\n"
        ".p2align 4\n"
        "adi_shim:\n"
        "  movq %r9, %r10\n"
        "  movq %r8, %r9\n"
        "  movq %rcx, %r8\n"
        "  movq %rdx, %rcx\n"
        "  movq %rsi, %rdx\n"
        "  movq %rdi, %rsi\n"
        "  movq %r11, %rdi\n"
        "  pushq %r10\n"
        "  call adi_dispatch\n"
        "  addq $8, %rsp\n"
        "  ret\n");

// --- bellek yardımcıları (guest VA == host VA) ---
uint64_t Machine::read_u64(uint64_t addr) {
  uint64_t v;
  std::memcpy(&v, reinterpret_cast<const void *>(addr), 8);
  return v;
}
void Machine::write_u64(uint64_t addr, uint64_t value) {
  std::memcpy(reinterpret_cast<void *>(addr), &value, 8);
}
void Machine::read_mem(uint64_t addr, void *dst, std::size_t n) {
  std::memcpy(dst, reinterpret_cast<const void *>(addr), n);
}
void Machine::write_mem(uint64_t addr, const void *src, std::size_t n) {
  std::memcpy(reinterpret_cast<void *>(addr), src, n);
}
std::string_view Machine::read_cstr_view(uint64_t addr, std::size_t max) {
  const char *p = reinterpret_cast<const char *>(addr);
  for (std::size_t i = 0; i < max; ++i)
    if (p[i] == 0)
      return std::string_view(p, i);
  throw std::runtime_error("unterminated guest string");
}
std::string Machine::read_cstr(uint64_t addr, std::size_t max) {
  return std::string(read_cstr_view(addr, max));
}

static uint64_t bump(uint64_t &cur, uint64_t end, uint64_t size) {
  size = (size + 15) & ~uint64_t(15);
  if (size == 0)
    size = 16;
  uint64_t next = cur + size;
  if (next < cur || next > end)
    throw std::runtime_error("emulated arena exhausted");
  uint64_t a = cur;
  cur = next;
  return a;
}
uint64_t Machine::scratch_alloc(uint64_t size) {
  uint64_t a = bump(impl_->scratch_cur, impl_->scratch_end, size);
  if (impl_->scratch_cur > impl_->scratch_hwm)
    impl_->scratch_hwm = impl_->scratch_cur;
  return a;
}
uint64_t Machine::object_alloc(uint64_t size) {
  uint64_t a = bump(impl_->object_cur, impl_->object_end, size);
  if (impl_->object_cur > impl_->object_hwm)
    impl_->object_hwm = impl_->object_cur;
  return a;
}
Heap &Machine::heap() { return *impl_->heap; }
FileSystem &Machine::fs() { return impl_->fs; }
uint64_t Machine::errno_cell() const { return impl_->errno_cell; }
uint64_t Machine::set_errno(int code) {
  std::int32_t c = code;
  write_mem(impl_->errno_cell, &c, 4);
  return ~uint64_t(0);
}
const std::array<std::uint8_t, 16> &Machine::host_uuid() const {
  return impl_->host_uuid;
}
Machine::Impl &Machine::impl() { return *impl_; }

void Machine::stop_runloop() {
  impl_->runloop = true;
  std::longjmp(g_escape, ESC_RUNLOOP);
}

// --- loader ---
static void map_fixed(uint64_t addr, uint64_t size, int prot,
                      std::vector<std::pair<uint64_t, std::size_t>> &maps) {
  uint64_t aligned = (size + 0xfff) & ~uint64_t(0xfff);
  void *p = mmap(reinterpret_cast<void *>(addr), aligned, prot,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  if (p == MAP_FAILED || reinterpret_cast<uint64_t>(p) != addr)
    throw std::runtime_error("mmap failed at 0x" + std::to_string(addr));
  maps.push_back({addr, aligned});
}

Machine::Machine(const Binary &binary) : impl_(std::make_unique<Impl>()) {
  auto &I = *impl_;
  I.binary = &binary;
  const int RW = PROT_READ | PROT_WRITE;
  const int RWX = PROT_READ | PROT_WRITE | PROT_EXEC;

  // Sabit bölgeler.
  map_fixed(REG_HEAP, REG_HEAP_SIZE, RW, I.maps);
  map_fixed(REG_STACK, REG_STACK_SIZE, RW, I.maps);
  map_fixed(REG_STUB, REG_STUB_SIZE, RWX, I.maps);
  map_fixed(REG_DATA, REG_DATA_SIZE, RW, I.maps);
  map_fixed(REG_SCRATCH, REG_ARENA_SIZE, RW, I.maps);
  map_fixed(REG_OBJECT, REG_ARENA_SIZE, RW, I.maps);

  // Segmentler (vmaddr'larına, RWX; __PAGEZERO ve boş atlanır).
  const auto &bytes = binary.bytes();
  for (const auto &s : binary.image().segments) {
    if (fnv1a_hash(s.name) == "__PAGEZERO"_fh || s.size == 0)
      continue;
    map_fixed(s.address, s.size, RWX, I.maps);
    if (s.file_size)
      std::memcpy(reinterpret_cast<void *>(s.address),
                  bytes.data() + s.file_offset, s.file_size);
  }

  I.heap = std::make_unique<Heap>();
  std::string heap_error;
  I.heap->init(REG_HEAP, REG_HEAP_SIZE, heap_error);
  I.errno_cell = scratch_alloc(8);

  // Import GOT: her giriş doğrudan namespaced native fonksiyonu gösterir.
  uint64_t data_index = 0;
  for (const auto &b : binary.image().bindings) {
    std::string name = b.symbol;
    std::size_t k = 0;
    while (k < name.size() && name[k] == '_')
      ++k;
    name = name.substr(k);

    if (is_data_symbol(name)) {
      auto it = I.cells.find(name);
      uint64_t address;
      if (it == I.cells.end()) {
        uint64_t slot = REG_DATA + data_index * 16;
        uint64_t object = REG_OBJECT + data_index * 16;
        write_u64(slot, object);
        I.cells[name] = slot;
        address = slot;
        ++data_index;
      } else {
        address = it->second;
      }
      write_u64(b.address, address + static_cast<uint64_t>(b.addend));
      continue;
    }

    uint64_t address = import_address(name);
    if (!address) {
      auto it =
          std::find(I.fallback_imports.begin(), I.fallback_imports.end(), name);
      uint64_t index;
      if (it == I.fallback_imports.end()) {
        index = I.fallback_imports.size();
        I.fallback_imports.push_back(name);
      } else {
        index = static_cast<uint64_t>(it - I.fallback_imports.begin());
      }
      uint64_t slot = REG_STUB + index * STUB_SLOT;
      if (slot + STUB_SLOT > REG_STUB + REG_STUB_SIZE)
        throw std::runtime_error("too many fallback imports");
      std::uint8_t trampoline[19];
      uint32_t import_index = static_cast<uint32_t>(index);
      uint64_t shim = reinterpret_cast<uint64_t>(&adi_shim);
      trampoline[0] = 0x49;
      trampoline[1] = 0xc7;
      trampoline[2] = 0xc3;
      std::memcpy(trampoline + 3, &import_index, sizeof(import_index));
      trampoline[7] = 0x48;
      trampoline[8] = 0xb8;
      std::memcpy(trampoline + 9, &shim, sizeof(shim));
      trampoline[17] = 0xff;
      trampoline[18] = 0xe0;
      write_mem(slot, trampoline, sizeof(trampoline));
      address = slot;
    }
    // GOT hedefi = fonksiyon adresi + addend.
    write_u64(b.address, address + static_cast<uint64_t>(b.addend));
  }
  // Dinamik nesneler data-sembol nesnelerinden sonra başlar.
  I.object_cur = REG_OBJECT + data_index * 16;
  if (I.object_cur > I.object_end)
    I.object_cur = REG_OBJECT; // güvenlik (nsyms küçük)
  if (I.object_cur > I.object_hwm)
    I.object_hwm = I.object_cur;

  g_active = this; // direct import fonksiyonları bu örneği kullanır
}

Machine::~Machine() {
  if (g_active == this)
    g_active = nullptr;
  for (auto &m : impl_->maps)
    munmap(reinterpret_cast<void *>(m.first), m.second);
}

Checkpoint Machine::checkpoint() {
  auto d = std::make_shared<Checkpoint::Data>();
  auto snap = [&](uint64_t base, uint64_t size) {
    std::vector<std::uint8_t> bytes(size);
    read_mem(base, bytes.data(), size);
    d->regions.emplace_back(base, std::move(bytes));
  };
  // Tüm yazılabilir guest belleğinin içeriği (yalnız __DATA yetmiyor; bkz Data).
  snap(REG_HEAP, REG_HEAP_SIZE);
  snap(REG_OBJECT, REG_ARENA_SIZE);
  snap(REG_SCRATCH, REG_ARENA_SIZE);
  for (const auto &s : impl_->binary->image().segments)
    switch (fnv1a_hash(s.name)) {
    case "__DATA"_fh:
    case "__DATA_CONST"_fh:
      snap(s.address, s.size);
      break;
    default:
      break;
    }
  d->heap = *impl_->heap;
  d->scratch_cur = impl_->scratch_cur;
  d->object_cur = impl_->object_cur;
  d->errno_cell = impl_->errno_cell;
  d->listener_block = impl_->listener_block;
  d->peer_block = impl_->peer_block;
  d->objects = impl_->objects;
  return Checkpoint(std::move(d));
}

void Machine::restore(const Checkpoint &checkpoint) {
  if (!checkpoint.data)
    throw std::runtime_error("empty checkpoint");
  const auto &d = *checkpoint.data;
  // Only the [REG_HEAP, high-water] prefix of the 16 MiB heap can differ from the
  // checkpoint: everything above was never allocated, so it still matches. Copy
  // just that prefix; other regions (small) are copied whole.
  const uint64_t heap_hwm = impl_->heap->high_water();
  for (const auto &r : d.regions) {
    uint64_t n = r.second.size();
    if (r.first == REG_HEAP) {
      uint64_t used = heap_hwm > REG_HEAP ? heap_hwm - REG_HEAP : 0;
      if (used < n)
        n = used;
    } else if (r.first == REG_OBJECT) {
      uint64_t used =
          impl_->object_hwm > REG_OBJECT ? impl_->object_hwm - REG_OBJECT : 0;
      if (used < n)
        n = used;
    } else if (r.first == REG_SCRATCH) {
      uint64_t used =
          impl_->scratch_hwm > REG_SCRATCH ? impl_->scratch_hwm - REG_SCRATCH : 0;
      if (used < n)
        n = used;
    }
    write_mem(r.first, r.second.data(), n);
  }
  *impl_->heap = d.heap;
  impl_->heap->raise_high_water(heap_hwm); // stay monotonic across restores
  impl_->scratch_cur = d.scratch_cur;
  impl_->object_cur = d.object_cur;
  impl_->errno_cell = d.errno_cell;
  impl_->listener_block = d.listener_block;
  impl_->peer_block = d.peer_block;
  impl_->objects = d.objects;
  impl_->has_reply = false;
  impl_->reply.clear();
}

void Machine::switch_device(const Checkpoint &checkpoint,
                            const std::array<std::uint8_t, 16> &host_uuid,
                            FileSystem fs) {
  restore(checkpoint);
  load_state(host_uuid, std::move(fs));
}

} // namespace adi
