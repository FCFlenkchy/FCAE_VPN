#pragma once
#include <cstddef>
#include <string>

namespace AddressText {
/// An IPv6 address is up to 39 characters, which at reading size does not fit
/// beside the flag and refresh control on a phone card. Abbreviate it the way
/// the design does ("2a02:6b8:…:9f21"): first two groups, an ellipsis, last
/// group. Short addresses and anything that is not colon-separated are kept
/// whole. Shared by both UI layers so the two show the same address.
inline std::string shorten_ipv6(const std::string& address) {
    if (address.size() <= 24) return address;
    const std::size_t first = address.find(':');
    if (first == std::string::npos) return address;
    const std::size_t head_end = address.find(':', first + 1);
    if (head_end == std::string::npos) return address;
    const std::size_t last = address.rfind(':');
    if (last == std::string::npos || last <= head_end) return address;
    return address.substr(0, head_end) + "\xe2\x80\xa6" + address.substr(last);
}
}
