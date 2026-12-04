#pragma once
// Compile-time string hashing (Fowler/Noll/Vo 1a). Lets the hot-path handlers
// dispatch on a selector/key by hashing it ONCE at runtime and matching against
// hashes computed at compile time ("literal"_fh), instead of comparing strings.
// Distinct keywords get distinct `case` labels, so a hash collision between two
// of them is a compile error ("duplicate case value") -- not a silent bug.
#include <cstddef>
#include <string_view>

namespace adi {

constexpr std::size_t fnv1a_hash(std::string_view data) {
  std::size_t prime = 16777619U;        // 32-bit FNV prime
  std::size_t offset_basis = 2166136261U; // 32-bit FNV offset basis
  if constexpr (sizeof(std::size_t) == 8) {
    prime = 1099511628211ULL;
    offset_basis = 14695981039346656037ULL;
  }
  std::size_t hash = offset_basis;
  for (char c : data) {
    hash ^= static_cast<unsigned char>(c);
    hash *= prime;
  }
  return hash;
}

constexpr std::size_t operator"" _fh(const char *str, std::size_t len) {
  return fnv1a_hash(std::string_view{str, len});
}

} // namespace adi
