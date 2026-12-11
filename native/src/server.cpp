#include "adi/base64.hpp"
#include "adi/fnv.hpp"
#include "adi/machine.hpp"
#include "adi/machine_internal.hpp"
#include "adi/state.hpp"
#include "nlohmann/json.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <fcntl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

using adi::fnv1a_hash;
using adi::operator"" _fh;

namespace {
using Json = nlohmann::json;

struct Address {
  std::string host;
  std::string port;
};

Address parse_address(const std::string &value) {
  if (value.empty())
    throw std::runtime_error("socket address is empty");
  if (value.front() == '[') {
    auto end = value.find(']');
    if (end == std::string::npos || end + 1 >= value.size() ||
        value[end + 1] != ':')
      throw std::runtime_error("socket address must be [host]:port");
    return {value.substr(1, end - 1), value.substr(end + 2)};
  }
  auto colon = value.rfind(':');
  if (colon == std::string::npos || colon == 0 || colon + 1 == value.size())
    throw std::runtime_error("socket address must be host:port");
  return {value.substr(0, colon), value.substr(colon + 1)};
}

int listen_one(const Address &address) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;
  addrinfo *addresses = nullptr;
  int rc = getaddrinfo(address.host.c_str(), address.port.c_str(), &hints,
                       &addresses);
  if (rc != 0)
    throw std::runtime_error(gai_strerror(rc));

  int listener = -1;
  for (addrinfo *it = addresses; it; it = it->ai_next) {
    listener = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
    if (listener < 0)
      continue;
    int reuse = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    if (bind(listener, it->ai_addr, it->ai_addrlen) == 0 &&
        listen(listener, 16) == 0)
      break;
    close(listener);
    listener = -1;
  }
  freeaddrinfo(addresses);
  if (listener < 0)
    throw std::runtime_error("could not bind or listen on socket address");
  return listener;
}

bool send_all(int fd, const std::string &text) {
  std::size_t sent = 0;
  while (sent < text.size()) {
    ssize_t n = send(fd, text.data() + sent, text.size() - sent, MSG_NOSIGNAL);
    if (n <= 0)
      return false;
    sent += static_cast<std::size_t>(n);
  }
  return true;
}

std::array<std::uint8_t, 16> parse_identifier(const Json &request) {
  const Json *value = nullptr;
  if (request.contains("identifier"))
    value = &request.at("identifier");
  else if (request.contains("adiIdentifier"))
    value = &request.at("adiIdentifier");
  else if (request.contains("Device") && request.at("Device").is_object() &&
           request.at("Device").contains("adiIdentifier"))
    value = &request.at("Device").at("adiIdentifier");
  if (!value || !value->is_string())
    throw std::runtime_error("request must include a base64 identifier");
  auto decoded = adi::base64_decode(value->get<std::string>());
  if (!decoded || decoded->size() != 16)
    throw std::runtime_error("identifier must decode to 16 bytes");
  std::array<std::uint8_t, 16> result{};
  std::copy(decoded->begin(), decoded->end(), result.begin());
  return result;
}

Json process_request(adi::Machine &machine, const adi::Checkpoint &checkpoint,
                     const std::string &line) {
  try {
    Json request = Json::parse(line);
    if (!request.is_object() || !request.contains("adi_pb") ||
        !request.at("adi_pb").is_string())
      throw std::runtime_error("request must include base64 adi_pb");
    auto state_bytes =
        adi::base64_decode(request.at("adi_pb").get<std::string>());
    if (!state_bytes)
      throw std::runtime_error("adi_pb is not valid base64");

    auto identifier = parse_identifier(request);
    adi::LoadedState state;
    std::string error;
    if (!adi::load_state(*state_bytes, identifier, state, error))
      throw std::runtime_error(error);

    machine.switch_device(checkpoint, state.host_uuid, std::move(state.fs));

    // op:"2fa" -> OFFLINE 2FA doğrulama kodu. dsid = HESABIN gerçek DSID'si (DsPrsId).
    // adi_pb o DSID için provision/sync edilmiş olmalı; değilse ADI hata döndürür.
    if (request.contains("op") && request.at("op").is_string() &&
        request.at("op").get<std::string>() == "2fa") {
      if (!request.contains("dsid"))
        throw std::runtime_error("2fa requires integer dsid (account DsPrsId)");
      const auto &dv = request.at("dsid");
      std::int64_t dsid;
      if (dv.is_number_integer())
        dsid = dv.get<std::int64_t>();
      else if (dv.is_string())
        dsid = std::stoll(dv.get<std::string>());
      else
        throw std::runtime_error("dsid must be an integer or numeric string");
      std::uint32_t code = machine.generate_2fa_code(dsid);
      return Json{{"ok", true}, {"code", code}};
    }

    auto [mid, otp] = machine.request_otp();
    auto rinfo = machine.routing();
    return Json{{"ok", true},
                {"headers",
                 {{"X-Apple-I-MD", adi::base64_encode(otp)},
                  {"X-Apple-I-MD-M", adi::base64_encode(mid)},
                  {"X-Apple-I-MD-RINFO", rinfo}}}};
  } catch (const std::exception &error) {
    return Json{{"ok", false}, {"error", error.what()}};
  }
}

void serve_client(int client, adi::Machine &machine,
                  const adi::Checkpoint &checkpoint) {
  std::string pending;
  char buffer[8192];
  for (;;) {
    ssize_t n = recv(client, buffer, sizeof(buffer), 0);
    if (n <= 0)
      return;
    pending.append(buffer, static_cast<std::size_t>(n));
    if (pending.size() > 5 * 1024 * 1024)
      return;
    for (;;) {
      auto newline = pending.find('\n');
      if (newline == std::string::npos)
        break;
      std::string line = pending.substr(0, newline);
      pending.erase(0, newline + 1);
      Json response = process_request(machine, checkpoint, line);
      if (!send_all(client, response.dump() + "\n"))
        return;
    }
  }
}

std::array<std::uint8_t, 16> random_host_uuid() {
  std::array<std::uint8_t, 16> result{};
  std::size_t offset = 0;
  while (offset < result.size()) {
    ssize_t n = getrandom(result.data() + offset, result.size() - offset, 0);
    if (n < 0 && errno == EINTR)
      continue;
    if (n < 0 && (errno == ENOSYS || errno == EPERM))
      break;
    if (n <= 0)
      throw std::runtime_error("could not generate host UUID");
    offset += static_cast<std::size_t>(n);
  }
  if (offset == result.size())
    return result;
  int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    throw std::runtime_error("could not open /dev/urandom");
  offset = 0;
  while (offset < result.size()) {
    ssize_t n = read(fd, result.data() + offset, result.size() - offset);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0) {
      close(fd);
      throw std::runtime_error("could not read /dev/urandom");
    }
    offset += static_cast<std::size_t>(n);
  }
  close(fd);
  return result;
}

Json process_provision_request(adi::Machine &machine,
                               const std::array<std::uint8_t, 16> &host_uuid,
                               const std::string &line, bool &finish) {
  try {
    Json request = Json::parse(line);
    if (!request.is_object() || !request.contains("op") ||
        !request.at("op").is_string())
      throw std::runtime_error("request must include op");
    const auto op = request.at("op").get<std::string>();
    if (fnv1a_hash(op) == "start"_fh) {
      if (!request.contains("spim") || !request.at("spim").is_string())
        throw std::runtime_error("start request must include base64 spim");
      auto spim = adi::base64_decode(request.at("spim").get<std::string>());
      if (!spim)
        throw std::runtime_error("spim is not valid base64");
      auto cpim = machine.start_provisioning(*spim);
      return Json{{"ok", true}, {"cpim", adi::base64_encode(cpim)}};
    }
    if (fnv1a_hash(op) == "finish"_fh) {
      finish = true;
      if (!request.contains("ptm") || !request.at("ptm").is_string() ||
          !request.contains("tk") || !request.at("tk").is_string() ||
          !request.contains("identifier") ||
          !request.at("identifier").is_string() ||
          !request.contains("rinfo") ||
          !request.at("rinfo").is_number_integer())
        throw std::runtime_error("invalid finish request");
      auto ptm = adi::base64_decode(request.at("ptm").get<std::string>());
      auto tk = adi::base64_decode(request.at("tk").get<std::string>());
      auto identifier_bytes =
          adi::base64_decode(request.at("identifier").get<std::string>());
      if (!ptm || !tk || !identifier_bytes)
        throw std::runtime_error("finish data is not valid base64");
      if (identifier_bytes->size() != 16)
        throw std::runtime_error("identifier must decode to 16 bytes");
      const auto &routing_json = request.at("rinfo");
      if (routing_json.is_number_integer() &&
          !routing_json.is_number_unsigned() &&
          routing_json.get<std::int64_t>() < 0)
        throw std::runtime_error("rinfo must be an unsigned 64-bit integer");
      std::uint64_t rinfo = routing_json.get<std::uint64_t>();
      std::array<std::uint8_t, 16> identifier{};
      std::copy(identifier_bytes->begin(), identifier_bytes->end(),
                identifier.begin());
      machine.finish_provisioning(*ptm, *tk);
      machine.set_routing(rinfo);
      if (!machine.is_machine_provisioned())
        throw std::runtime_error("machine is not provisioned after finish");
      return Json{{"ok", true},
                  {"adi_pb", adi::export_state(machine.impl().fs, host_uuid,
                                               identifier)}};
    }
    throw std::runtime_error("unknown provisioning operation");
  } catch (const std::exception &error) {
    return Json{{"ok", false}, {"error", error.what()}};
  }
}

void serve_provision_client(int client, adi::Machine &machine,
                            const std::array<std::uint8_t, 16> &host_uuid) {
  std::string pending;
  char buffer[8192];
  for (;;) {
    ssize_t n = recv(client, buffer, sizeof(buffer), 0);
    if (n <= 0)
      return;
    pending.append(buffer, static_cast<std::size_t>(n));
    if (pending.size() > 5 * 1024 * 1024)
      return;
    for (;;) {
      auto newline = pending.find('\n');
      if (newline == std::string::npos)
        break;
      std::string line = pending.substr(0, newline);
      pending.erase(0, newline + 1);
      bool finish = false;
      Json response =
          process_provision_request(machine, host_uuid, line, finish);
      if (!send_all(client, response.dump() + "\n") || finish)
        return;
    }
  }
}
} // namespace

int main(int argc, char **argv) {
  const bool provision =
      argc >= 2 && fnv1a_hash(std::string(argv[1])) == "--provision"_fh;
  if ((!provision && (argc < 2 || argc > 3)) ||
      (provision && (argc < 3 || argc > 4))) {
    std::cerr << "usage: adi-serve <host:port> [CoreADI binary]\n"
                 "       adi-serve --provision <host:port> [CoreADI binary]\n";
    return 2;
  }
  try {
    const std::string address_arg = provision ? argv[2] : argv[1];
    const std::string binary_path = provision ? (argc == 4 ? argv[3] : "assets/local/CoreADI-26.x86_64")
                                              : (argc == 3 ? argv[2] : "assets/local/CoreADI-26.x86_64");
    adi::Binary binary = adi::Binary::open(binary_path);
    adi::Machine machine(binary);
    auto host_uuid = provision ? random_host_uuid()
                               : std::array<std::uint8_t, 16>{};
    machine.load_state(host_uuid, adi::FileSystem{});
    machine.boot();
    std::optional<adi::Checkpoint> checkpoint;
    if (!provision)
      checkpoint.emplace(machine.checkpoint());

    Address address = parse_address(address_arg);
    int listener = listen_one(address);
    std::cout << "READY " << address_arg << std::endl;
    if (provision) {
      int client;
      do {
        client = accept(listener, nullptr, nullptr);
      } while (client < 0 && errno == EINTR);
      close(listener);
      if (client < 0)
        throw std::runtime_error("accept failed");
      serve_provision_client(client, machine, host_uuid);
      close(client);
    } else {
      for (;;) {
        int client;
        do {
          client = accept(listener, nullptr, nullptr);
        } while (client < 0 && errno == EINTR);
        if (client < 0) {
          close(listener);
          throw std::runtime_error("accept failed");
        }
        serve_client(client, machine, *checkpoint);
        close(client);
      }
    }
    close(listener);
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
