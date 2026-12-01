// Fuzz the TLS CLIENT side: sockpp acts as client (SSL_connect via
// tls_context::wrap_socket) and the fuzz input is the server's byte stream
// (ServerHello, Certificate, ... and application records).
// Byte 0 selects the client configuration; the rest is the server stream.
// Built twice: fuzz_tls_client (OpenSSL) and fuzz_tls_client_mbedtls (MbedTLS).
#include "fuzz_tls_handshake.inc"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1 || size > MAX_PEER_BYTES)
        return -1;
    const uint8_t mode = data[0];
    ++data;
    --size;

    // A fresh context per input: no session cache or other state carries over.
    auto ctx = tls_context::client();
    (void)ctx.set_alpn_protocols({"h2", "http/1.1"});
#if defined(SOCKPP_MBEDTLS)
    switch (mode % 4) {
#else
    switch (mode % 3) {
#endif
        case 0:  // no verification: the peer's certificates are parsed and accepted
            ctx.set_verify(tls_context::verify_t::NONE);
            break;
        case 1:  // verify against the sockpp test CA
            (void)ctx.set_root_certs(TEST_CA_CRT);
            ctx.set_verify(tls_context::verify_t::PEER);
            break;
#if defined(SOCKPP_MBEDTLS)
        case 2:  // certificate pinning (verify_callback); MbedTLS takes the cert data
            ctx.allow_only_certificate(TEST_SERVER_CRT);
            break;
        default:  // MbedTLS only: CA lookup through the root cert locator (trusted_cert_callback)
            ctx.set_root_cert_locator([](string, string& root) {
                root = TEST_CA_CRT;
                return true;
            });
            ctx.set_verify(tls_context::verify_t::PEER);
            break;
#else
        default:  // certificate pinning (pin_verify_cb)
            if (auto c = tls_certificate::from_pem(TEST_SERVER_CRT); c)
                ctx.allow_only_certificate(c.value());
            break;
#endif
    }
    if (mode & 0x80)
        (void)ctx.set_identity(TEST_CLIENT_CRT, TEST_CLIENT_KEY);
    run_handshake(ctx, data, size, "localhost");
    return 0;
}
