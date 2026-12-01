// Shared body for the TLS handshake harnesses: the fuzz input is everything the
// remote peer sends. It is written into one end of a UNIX socketpair, whose write
// side is then shut down, and sockpp's tls_context::wrap_socket() runs the
// handshake on the other end, followed by reads until EOF/error.
#include <signal.h>
#include <sys/socket.h>

#include <cstdint>
#include <memory>
#include <string>

#include "sockpp/socket.h"
#include "sockpp/tls/certificate.h"
#include "sockpp/tls/certificate_chain.h"
#include "sockpp/tls/context.h"
#include "sockpp/tls/socket.h"
#include "sockpp/unix/unix_stream_socket.h"
#include "test_keys.h"

using namespace sockpp;

// Keep every input fully buffered in the socketpair (default AF_UNIX buffer is
// ~200 KiB) so the handshake can never block waiting for the writer.
static constexpr size_t MAX_PEER_BYTES = 64 * 1024;

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    socket_initializer::initialize();
    ::signal(SIGPIPE, SIG_IGN);
    return 0;
}

static void run_handshake(tls_context& ctx,  // non-const: MbedTLS wrap_socket() is not const
                          const uint8_t* data, size_t size,
                          const std::string& peer_name) {
    auto pr = unix_stream_socket::pair();
    if (!pr)
        return;
    auto [local, remote] = pr.release();
    if (size)
        (void)remote.write(data, size);
    (void)remote.shutdown(SHUT_WR);

    auto res = ctx.wrap_socket(std::move(local), peer_name);
    if (!res)
        return;
    auto& tls = *res.value();
    (void)tls.peer_certificate();
    for (const auto& c : tls.peer_certificate_chain()) (void)c.subject_name();
    (void)tls.peer_certificate_status_message();
    (void)tls.negotiated_version();
    (void)tls.negotiated_cipher();
    (void)tls.negotiated_group();
    (void)tls.negotiated_alpn_protocol();
    char buf[4096];
    for (int i = 0; i < 64; ++i) {
        auto r = tls.read(buf, sizeof(buf));
        if (!r || r.value() == 0)
            break;
    }
    (void)tls.received_shutdown();
    (void)tls.send_close_notify();
}
