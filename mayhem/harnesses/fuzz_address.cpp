// Fuzz sockpp's address and CAN frame types built from raw untrusted bytes:
// sock_address_any -> inet_address / inet6_address / unix_address / canbus_address,
// string -> inet/inet6 (numeric literals only, no DNS) and unix_address,
// raw bytes -> canbus_frame / canbusfd_frame conversions; to_string() on all.
#include <arpa/inet.h>
#include <sys/socket.h>

#include <cstdint>
#include <cstring>
#include <sstream>
#include <string>

#include "sockpp/canbus/canbus_address.h"
#include "sockpp/canbus/canbus_frame.h"
#include "sockpp/inet_address.h"
#include "sockpp/sock_address.h"
#include "sockpp/unix/unix_address.h"

using namespace sockpp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return -1;
    const uint8_t sel = data[0];
    ++data;
    --size;

    // 1) Raw sockaddr bytes (as received from accept()/recvfrom()).
    {
        sockaddr_storage ss{};
        socklen_t n = socklen_t(size < sizeof(ss) ? size : sizeof(ss));
        std::memcpy(&ss, data, n);
        error_code ec;
        sock_address_any any(ss, n, ec);
        if (!ec) {
            std::ostringstream os;
            { error_code e; inet_address a(any, e); if (!e) os << a << a.to_string(); }
            { error_code e; inet6_address a(any, e); if (!e) os << a << a.to_string(); }
            { error_code e; unix_address a(any, e); if (!e) os << a << a.path(); }
            { error_code e; canbus_address a(any, e); if (!e) os << a.to_string(); }
            (void)os.str();
        }
    }

    // 2) Address strings. inet/inet6 only for literals so getaddrinfo never hits DNS.
    std::string s(reinterpret_cast<const char*>(data), size);
    in_port_t port = in_port_t(sel * 257);
    {
        in_addr a4;
        in6_addr a6;
        error_code e;
        if (::inet_pton(AF_INET, s.c_str(), &a4) == 1) {
            inet_address a(s, port, e);
            if (!e) (void)a.to_string();
        }
        if (::inet_pton(AF_INET6, s.c_str(), &a6) == 1) {
            inet6_address a(s, port, e);
            if (!e) (void)a.to_string();
        }
        error_code ue;
        unix_address u(s, ue);
        if (!ue) {
            (void)u.path();
            (void)u.to_string();
        }
        error_code ce;
        canbus_address c(s, ce);
        if (!ce) (void)c.to_string();
    }

    // 3) CAN frames from bytes.
    if (size >= 4) {
        canid_t id;
        std::memcpy(&id, data, 4);
        error_code e;
        canbus_frame f(id, data + 4, size - 4, e);
        if (!e) {
            canbusfd_frame fd(f);
            (void)fd;
        }
        canbusfd_frame fd2(id, data + 4, size - 4 > CANFD_MAX_DLEN ? CANFD_MAX_DLEN : size - 4);
        error_code e2;
        canbus_frame back(fd2, e2);
        (void)back;
    }
    return 0;
}
