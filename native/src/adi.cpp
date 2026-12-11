// Boot + wire komutları (adi.rs) + üst düzey generate_headers.
#include "adi/adi.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <stdexcept>

#include "adi/base64.hpp"
#include "adi/machine_internal.hpp"
#include "adi/state.hpp"

namespace adi {

namespace {
constexpr std::int64_t DSID = -2;
constexpr std::uint32_t OP_IS_PROVISIONED = 0xb0eda7af;
constexpr std::uint32_t OP_START_PROVISIONING = 0x716bd86c;
constexpr std::uint32_t OP_FINISH_PROVISIONING = 0x0b2b3196;
constexpr std::uint32_t OP_CANCEL_PROVISIONING = 0x55a637c0;
constexpr std::uint32_t OP_GET_ROUTING = 0x85fe63b0;
constexpr std::uint32_t OP_REQUEST_OTP = 0xcfe0b46a;
constexpr std::uint32_t OP_SET_ROUTING = 0x632b8d6e;
constexpr std::uint32_t OP_GEN_2FA_CODE = 0x385b2ce8; // Gen2FACode (os-findmy-e MAGIC)
constexpr std::int32_t ADI_ERR_NOT_PROVISIONED = -45061;

void put_be32(std::vector<std::uint8_t> &v, std::uint32_t x) {
  v.push_back(x >> 24);
  v.push_back(x >> 16);
  v.push_back(x >> 8);
  v.push_back(x);
}
void put_be64(std::vector<std::uint8_t> &v, uint64_t x) {
  for (int i = 7; i >= 0; --i)
    v.push_back(static_cast<std::uint8_t>(x >> (i * 8)));
}
std::vector<std::uint8_t> dsid_be() {
  std::vector<std::uint8_t> v;
  put_be64(v, static_cast<uint64_t>(DSID));
  return v;
}
// adi.rs vector(): u32-be uzunluk + o kadar bayt. input'u ilerletir.
std::vector<std::uint8_t> take_vector(const std::uint8_t *&p,
                                      const std::uint8_t *end) {
  if (end - p < 4)
    throw std::runtime_error("truncated ADI response");
  std::uint32_t n = (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) |
                    (std::uint32_t(p[2]) << 8) | p[3];
  p += 4;
  if (static_cast<uint64_t>(end - p) < n)
    throw std::runtime_error("truncated ADI response");
  std::vector<std::uint8_t> out(p, p + n);
  p += n;
  return out;
}
void push_vector(std::vector<std::uint8_t> &out,
                 const std::vector<std::uint8_t> &input) {
  if (input.empty() || input.size() > 64 * 1024)
    throw std::runtime_error("invalid ADI input size");
  put_be32(out, static_cast<std::uint32_t>(input.size()));
  out.insert(out.end(), input.begin(), input.end());
}
} // namespace

namespace detail {
std::vector<std::uint8_t>
provisioning_start_body(const std::vector<std::uint8_t> &spim) {
  auto body = dsid_be();
  push_vector(body, spim);
  return body;
}

std::vector<std::uint8_t>
provisioning_finish_body(std::uint32_t session,
                         const std::vector<std::uint8_t> &ptm,
                         const std::vector<std::uint8_t> &tk) {
  std::vector<std::uint8_t> body;
  put_be32(body, session);
  push_vector(body, ptm);
  push_vector(body, tk);
  return body;
}

std::vector<std::uint8_t> provisioning_session_body(std::uint32_t session) {
  std::vector<std::uint8_t> body;
  put_be32(body, session);
  return body;
}

std::vector<std::uint8_t> set_routing_body(std::uint64_t routing) {
  if (routing == 0)
    throw std::runtime_error("routing must not be zero");
  auto body = dsid_be();
  put_be64(body, routing);
  return body;
}
} // namespace detail

void Machine::load_state(const std::array<std::uint8_t, 16> &host_uuid,
                         FileSystem fs) {
  impl_->host_uuid = host_uuid;
  impl_->fs = std::move(fs);
}

void Machine::boot() {
  auto &I = *impl_;
  uint64_t path = scratch_alloc(32);
  const char p[] = "/usr/libexec/adid";
  write_mem(path, p, sizeof(p)); // '\0' dahil
  uint64_t argv = scratch_alloc(16);
  write_u64(argv, path);
  write_u64(argv + 8, 0);

  int r = invoke_guest(ENTRY_ADDR, 1, argv);
  if (r == ESC_FAULT)
    throw std::runtime_error("boot fault: " + guest_fault_msg());
  if (r != ESC_RUNLOOP || !I.runloop)
    throw std::runtime_error("daemon did not reach run loop");

  uint64_t peer = xpc_object(*this, XpcObject{XpcObject::Peer, {}, {}, {}});
  if (I.listener_block == 0)
    throw std::runtime_error("missing listener block");
  uint64_t fn = read_u64(I.listener_block + 16);
  r = invoke_guest(fn, I.listener_block, peer);
  if (r == ESC_FAULT)
    throw std::runtime_error("listener fault: " + guest_fault_msg());
  if (r != ESC_NORMAL)
    throw std::runtime_error("listener did not return");
  if (I.peer_block == 0)
    throw std::runtime_error("missing peer block");
}

// (status, data) — runtime.rs::call native portu.
static std::pair<std::int32_t, std::vector<std::uint8_t>>
wire_call(Machine &m, std::uint32_t code,
          const std::vector<std::uint8_t> &body) {
  auto &I = m.impl();
  if (body.size() > 128 * 1024)
    throw std::runtime_error("ADI request too large");
  if (I.peer_block == 0)
    throw std::runtime_error("daemon not booted");

  uint64_t saved_scratch = I.scratch_cur;
  uint64_t saved_object = I.object_cur;
  auto saved_objects = I.objects;

  std::pair<std::int32_t, std::vector<std::uint8_t>> result;
  std::string err;
  try {
    std::vector<std::uint8_t> request;
    put_be32(request, 1);
    put_be32(request, code);
    put_be32(request, 1);
    request.insert(request.end(), body.begin(), body.end());

    I.has_reply = false;
    I.reply.clear();
    XpcObject msg{XpcObject::Dictionary, {}, {}, {}};
    msg.dict["data"] = request;
    uint64_t message = xpc_object(m, std::move(msg));

    uint64_t fn = Machine::read_u64(I.peer_block + 16);
    int r = invoke_guest(fn, I.peer_block, message);
    if (r == ESC_FAULT)
      throw std::runtime_error("call fault: " + guest_fault_msg());
    if (r != ESC_NORMAL)
      throw std::runtime_error("peer block did not return");

    if (!I.has_reply)
      throw std::runtime_error("missing XPC reply");
    auto it = I.reply.find("data");
    if (it == I.reply.end())
      throw std::runtime_error("missing ADI reply data");
    const auto &data = it->second;
    if (data.size() < 4)
      throw std::runtime_error("short ADI reply");
    std::int32_t status = (std::int32_t(data[0]) << 24) |
                          (std::int32_t(data[1]) << 16) |
                          (std::int32_t(data[2]) << 8) | data[3];
    result = {status, std::vector<std::uint8_t>(data.begin() + 4, data.end())};
  } catch (const std::exception &e) {
    err = e.what();
  }
  // arena + nesne durumunu geri al (runtime.rs ile birebir).
  I.scratch_cur = saved_scratch;
  I.object_cur = saved_object;
  I.objects = std::move(saved_objects);
  I.has_reply = false;
  I.reply.clear();
  if (!err.empty())
    throw std::runtime_error(err);
  return result;
}

static std::vector<std::uint8_t> must(Machine &m, std::uint32_t code,
                                      const std::vector<std::uint8_t> &body) {
  auto [status, bytes] = wire_call(m, code, body);
  if (status != 0)
    throw std::runtime_error("ADI error status " + std::to_string(status));
  return bytes;
}

bool Machine::is_machine_provisioned() {
  auto [status, bytes] = wire_call(*this, OP_IS_PROVISIONED, dsid_be());
  (void)bytes;
  if (status == 0)
    return true;
  if (status == ADI_ERR_NOT_PROVISIONED)
    return false;
  throw std::runtime_error("ADI error status " + std::to_string(status));
}

std::vector<std::uint8_t>
Machine::start_provisioning(const std::vector<std::uint8_t> &spim) {
  auto bytes = must(*this, OP_START_PROVISIONING,
                    detail::provisioning_start_body(spim));
  if (bytes.size() < 4)
    throw std::runtime_error("truncated ADI response");
  const std::uint8_t *p = bytes.data();
  const std::uint8_t *end = p + bytes.size();
  auto cpim = take_vector(p, end);
  if (end - p < 4)
    throw std::runtime_error("truncated ADI response");
  const std::uint32_t session = (std::uint32_t(p[0]) << 24) |
                                (std::uint32_t(p[1]) << 16) |
                                (std::uint32_t(p[2]) << 8) | p[3];
  if (cpim.empty())
    throw std::runtime_error("empty CPIM");
  impl().prov_session = session;
  return cpim;
}

void Machine::finish_provisioning(const std::vector<std::uint8_t> &ptm,
                                  const std::vector<std::uint8_t> &tk) {
  must(*this, OP_FINISH_PROVISIONING,
       detail::provisioning_finish_body(impl().prov_session, ptm, tk));
}

void Machine::cancel_provisioning() {
  must(*this, OP_CANCEL_PROVISIONING,
       detail::provisioning_session_body(impl().prov_session));
}

void Machine::set_routing(std::uint64_t routing) {
  must(*this, OP_SET_ROUTING, detail::set_routing_body(routing));
}

uint64_t Machine::routing() {
  auto bytes = must(*this, OP_GET_ROUTING, dsid_be());
  if (bytes.size() != 8)
    throw std::runtime_error("invalid routing response");
  uint64_t r = 0;
  for (int i = 0; i < 8; ++i)
    r = (r << 8) | bytes[i];
  return r;
}

std::pair<std::vector<std::uint8_t>, std::vector<std::uint8_t>>
Machine::request_otp() {
  auto bytes = must(*this, OP_REQUEST_OTP, dsid_be());
  const std::uint8_t *p = bytes.data();
  const std::uint8_t *end = p + bytes.size();
  auto mid = take_vector(p, end);
  auto otp = take_vector(p, end);
  if (mid.empty() || otp.empty() || p != end)
    throw std::runtime_error("invalid OTP response");
  return {mid, otp};
}

// 2FA doğrulama kodu (offline). Body = HESABIN gerçek DSID'si (8-bayt BE), -2 DEĞİL.
// Reply ilk 4 bayt = u32 BE kod (os-findmy-e generate_2fa_code ile birebir).
std::uint32_t Machine::generate_2fa_code(std::int64_t ds_id) {
  std::vector<std::uint8_t> body;
  put_be64(body, static_cast<std::uint64_t>(ds_id));
  auto bytes = must(*this, OP_GEN_2FA_CODE, body);
  if (bytes.size() < 4)
    throw std::runtime_error("truncated 2FA response");
  return (std::uint32_t(bytes[0]) << 24) | (std::uint32_t(bytes[1]) << 16) |
         (std::uint32_t(bytes[2]) << 8) | bytes[3];
}

bool generate_headers(const std::string &binary_path,
                      const std::vector<std::uint8_t> &adi_pb_json,
                      const std::array<std::uint8_t, 16> &identifier,
                      Headers &out, std::string &error) {
  try {
    Binary binary = Binary::open(binary_path);
    LoadedState ls;
    if (!load_state(adi_pb_json, identifier, ls, error))
      return false;
    Machine m(binary);
    m.load_state(ls.host_uuid, std::move(ls.fs));
    m.boot();
    auto [mid, otp] = m.request_otp();
    uint64_t rinfo = m.routing();
    out = Headers{base64_encode(otp), base64_encode(mid), rinfo};
    error.clear();
    return true;
  } catch (const std::exception &e) {
    error = e.what();
  } catch (...) {
    error = "unknown error while generating headers";
  }
  return false;
}


bool run_bench(const std::string &binary_path,
               const std::vector<std::uint8_t> &adi_pb_json,
               const std::array<std::uint8_t, 16> &identifier, int iters,
               BenchResult &out, std::string &error) {
  using clock = std::chrono::steady_clock;
  auto ms = [](clock::duration d) {
    return std::chrono::duration<double, std::milli>(d).count();
  };
  try {
    if (iters < 1)
      iters = 1;
    Binary binary = Binary::open(binary_path);
    LoadedState ls0;
    if (!load_state(adi_pb_json, identifier, ls0, error))
      return false;

    Machine m(binary);
    auto t0 = clock::now();
    m.load_state(ls0.host_uuid, ls0.fs); // copy: keep ls0.fs for reuse
    m.boot();
    auto t1 = clock::now();
    Checkpoint ckpt = m.checkpoint();
    auto t2 = clock::now();

    out = BenchResult{};
    out.iters = iters;
    out.boot_ms = ms(t1 - t0);
    out.checkpoint_ms = ms(t2 - t1);

    std::vector<double> work;
    work.reserve(iters);
    double parse_total = 0, work_total = 0, switch_total = 0, otp_total = 0;
    for (int i = 0; i < iters; ++i) {
      LoadedState ls;
      auto p0 = clock::now();
      if (!load_state(adi_pb_json, identifier, ls, error))
        return false;
      auto p1 = clock::now();
      m.switch_device(ckpt, ls.host_uuid, std::move(ls.fs));
      auto p1b = clock::now();
      auto [mid, otp] = m.request_otp();
      auto p2 = clock::now();
      parse_total += ms(p1 - p0);
      switch_total += ms(p1b - p1);
      otp_total += ms(p2 - p1b);
      double w = ms(p2 - p1);
      work_total += w;
      work.push_back(w);
      if (i == 0)
        out.first = Headers{base64_encode(otp), base64_encode(mid), m.routing()};
    }
    std::sort(work.begin(), work.end());
    out.parse_avg_ms = parse_total / iters;
    out.work_avg_ms = work_total / iters;
    out.switch_avg_ms = switch_total / iters;
    out.otp_avg_ms = otp_total / iters;
    out.work_min_ms = work.front();
    out.work_p50_ms = work[work.size() / 2];
    out.work_p99_ms = work[(work.size() * 99) / 100];
    out.total_avg_ms = out.parse_avg_ms + out.work_avg_ms;
    out.ops_per_sec = out.total_avg_ms > 0 ? 1000.0 / out.total_avg_ms : 0;
    error.clear();
    return true;
  } catch (const std::exception &e) {
    error = e.what();
  } catch (...) {
    error = "unknown error during benchmark";
  }
  return false;
}

} // namespace adi
