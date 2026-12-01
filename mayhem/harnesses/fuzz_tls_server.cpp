// Fuzz the TLS SERVER side: sockpp acts as server (SSL_accept via
// tls_context::wrap_socket) and the fuzz input is the client's byte stream
// (ClientHello, ... and application records).
// Byte 0 selects the server configuration; the rest is the client stream.
// Built twice: fuzz_tls_server (OpenSSL) and fuzz_tls_server_mbedtls (MbedTLS).
#include "fuzz_tls_handshake.inc"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1 || size > MAX_PEER_BYTES)
        return -1;
    const uint8_t mode = data[0];
    ++data;
    --size;

    auto ctx = tls_context::server();
    if (!ctx.set_identity(TEST_SERVER_CRT, TEST_SERVER_KEY))
        __builtin_trap();  // embedded test identity must always load
    (void)ctx.set_alpn_protocols({"h2", "http/1.1"});
    if (mode & 1) {
        (void)ctx.set_root_certs(TEST_CA_CRT);
        ctx.require_peer_cert(true, (mode & 2) != 0);
    }
    if (mode & 4)
        (void)ctx.set_psk("client1", binary(32, 0x42));
    if (mode & 8)  // server-side PSK lookup by the client's identity
        (void)ctx.set_psk_callback([](const string& id) {
            return id == "client1" ? binary(32, 0x42) : binary{};
        });
    run_handshake(ctx, data, size, "");
    return 0;
}
