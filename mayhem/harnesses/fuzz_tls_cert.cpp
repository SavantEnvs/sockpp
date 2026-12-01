// Fuzz sockpp's TLS certificate/key parsing (OpenSSL or MbedTLS backend):
// tls_certificate::from_pem/from_der/chain_from_pem, tls_certificate_chain::from_pem,
// tls_context::set_root_certs/set_identity (the code changed by upstream 82ed1273),
// then every accessor on each parsed certificate.
// Input: either the whole blob, or (split at the first "\n--KEY--\n" marker) cert part + key part.
#include <cstdint>
#include <cstring>
#include <string>
#include <system_error>

#include "sockpp/socket.h"
#include "sockpp/tls/certificate.h"
#include "sockpp/tls/certificate_chain.h"
#include "sockpp/tls/context.h"

using namespace sockpp;

static void touch(const tls_certificate& c) {
    if (!c.is_valid())
        return;
    (void)c.subject_name();
    (void)c.issuer_name();
    (void)c.not_before_str();
    (void)c.not_after_str();
    (void)c.not_before();
    (void)c.not_after();
    (void)c.serial_number();
    (void)c.serial_number_hex();
    (void)c.fingerprint_sha256();
    for (const auto& san : c.subject_alt_names()) (void)san;
    (void)c.key_usage();
    (void)c.extended_key_usage();
    auto der = c.to_der();
    auto pem = c.to_pem();
    // Round trip: what we serialized must parse again.
    (void)tls_certificate::from_der(der);
    (void)tls_certificate::from_pem(pem);
}

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    socket_initializer::initialize();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string s(reinterpret_cast<const char*>(data), size);

    if (auto r = tls_certificate::from_pem(s); r)
        touch(r.value());
    if (auto r = tls_certificate::from_der(binary(data, data + size)); r)
        touch(r.value());
    if (auto r = tls_certificate::chain_from_pem(s); r)
        for (const auto& c : r.value()) touch(c);

    tls_certificate_chain chain;
    if (auto r = tls_certificate_chain::from_pem(s); r) {
        chain = r.release();
        (void)chain.is_valid();
        (void)chain.is_self_signed();
        (void)chain.to_pem();
    }

    std::string cert = s, key = s;
    static const char MARK[] = "\n--KEY--\n";
    if (auto pos = s.find(MARK); pos != std::string::npos) {
        cert = s.substr(0, pos);
        key = s.substr(pos + sizeof(MARK) - 1);
    }

    {
        auto ctx = tls_context::client();
        // The OpenSSL backend reports a bad blob in its result<>; the MbedTLS one
        // declares set_root_certs() void and reports it by throwing std::system_error.
        try {
            (void)ctx.set_root_certs(s);
        }
        catch (const std::system_error&) {
        }
        (void)ctx.set_identity(cert, key);
    }
    if (!chain.empty()) {
        auto ctx = tls_context::server();
        (void)ctx.set_identity(chain, key);
    }
    return 0;
}
