// Local QUIC endpoints for the Rust roundtrip test. No credentials or files needed.
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <thread>

namespace {
constexpr unsigned char alpn[] = {3, 'g', 't', 'c'};

void check(bool ok, int line) {
    if (ok) return;
    std::fprintf(stderr, "QUIC loopback failed at line %d\n", line);
    ERR_print_errors_fp(stderr);
    std::exit(1);
}
#define CHECK(expr) check(bool(expr), __LINE__)

template<class T, void (*Free)(T*)>
auto owned(T* ptr) {
    CHECK(ptr);
    return std::unique_ptr<T, decltype(Free)>(ptr, Free);
}

struct Endpoint {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    sockaddr_in address{};

    Endpoint() {
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        auto* addr = reinterpret_cast<sockaddr*>(&address);
        socklen_t size = sizeof(address);
        CHECK(fd >= 0 && bind(fd, addr, size) == 0);
        CHECK(getsockname(fd, addr, &size) == 0);
    }
    ~Endpoint() { close(fd); }
    uint16_t port() const { return ntohs(address.sin_port); }
};

void configureTls(SSL_CTX* server, SSL_CTX* client) {
    auto key = owned<EVP_PKEY, EVP_PKEY_free>(EVP_EC_gen("prime256v1"));
    auto cert = owned<X509, X509_free>(X509_new());
    CHECK(X509_set_version(cert.get(), 2));
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1));
    CHECK(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60));
    CHECK(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600));
    auto name = owned<X509_NAME, X509_NAME_free>(X509_NAME_new());
    constexpr unsigned char host[] = "localhost";
    CHECK(X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, host, -1, -1, 0));
    CHECK(X509_set_subject_name(cert.get(), name.get()));
    CHECK(X509_set_issuer_name(cert.get(), name.get()));
    CHECK(X509_set_pubkey(cert.get(), key.get()));
    CHECK(X509_sign(cert.get(), key.get(), EVP_sha256()) > 0);
    CHECK(SSL_CTX_use_certificate(server, cert.get()));
    CHECK(SSL_CTX_use_PrivateKey(server, key.get()));
    CHECK(X509_STORE_add_cert(SSL_CTX_get_cert_store(client), cert.get()));
    SSL_CTX_set_verify(client, SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_alpn_select_cb(server, [](SSL*, const unsigned char** out, unsigned char* size,
                                        const unsigned char* in, unsigned int len, void*) {
        if (len != sizeof(alpn) || std::memcmp(in, alpn, len)) return SSL_TLSEXT_ERR_ALERT_FATAL;
        *out = alpn + 1;
        *size = alpn[0];
        return SSL_TLSEXT_ERR_OK;
    }, nullptr);
}

using Block = std::array<unsigned char, 4096>;

Block readBlock(SSL* conn) {
    Block block{};
    size_t offset = 0;
    while (offset < block.size()) {
        size_t n = 0;
        CHECK(SSL_read_ex(conn, block.data() + offset, block.size() - offset, &n) && n);
        offset += n;
    }
    return block;
}

void writeBlock(SSL* conn, const Block& block) {
    size_t n = 0;
    CHECK(SSL_write_ex(conn, block.data(), block.size(), &n) && n == block.size());
}
}

int main() {
    alarm(20);
    Endpoint client, server;
    auto serverCtx = owned<SSL_CTX, SSL_CTX_free>(SSL_CTX_new(OSSL_QUIC_server_method()));
    auto clientCtx = owned<SSL_CTX, SSL_CTX_free>(SSL_CTX_new(OSSL_QUIC_client_method()));
    configureTls(serverCtx.get(), clientCtx.get());
    auto listener = owned<SSL, SSL_free>(SSL_new_listener(serverCtx.get(), 0));
    CHECK(SSL_set_fd(listener.get(), server.fd));
    CHECK(SSL_listen(listener.get()));
    std::printf("%u %u\n", unsigned(client.port()), unsigned(server.port()));
    std::fflush(stdout);
    unsigned port = 0;
    CHECK(std::scanf("%u", &port) == 1 && port > 0 && port <= UINT16_MAX);

    constexpr size_t rounds = 16;
    std::jthread echo([&] {
        auto conn = owned<SSL, SSL_free>(SSL_accept_connection(listener.get(), 0));
        for (size_t i = 0; i < rounds; ++i) writeBlock(conn.get(), readBlock(conn.get()));
        unsigned char done = 0;
        CHECK(SSL_read(conn.get(), &done, 1) == 1 && done == 1);
    });

    auto conn = owned<SSL, SSL_free>(SSL_new(clientCtx.get()));
    auto peer = owned<BIO_ADDR, BIO_ADDR_free>(BIO_ADDR_new());
    auto loopback = htonl(INADDR_LOOPBACK);
    CHECK(BIO_ADDR_rawmake(peer.get(), AF_INET, &loopback, sizeof(loopback), htons(port)));
    CHECK(SSL_set_fd(conn.get(), client.fd));
    CHECK(SSL_set1_initial_peer_addr(conn.get(), peer.get()));
    CHECK(SSL_set_alpn_protos(conn.get(), alpn, sizeof(alpn)) == 0);
    CHECK(SSL_connect(conn.get()) == 1);
    CHECK(SSL_get_verify_result(conn.get()) == X509_V_OK);
    Block block{};
    for (size_t i = 0; i < rounds; ++i) {
        for (size_t j = 0; j < block.size(); ++j) block[j] = static_cast<unsigned char>(i + j);
        writeBlock(conn.get(), block);
        CHECK(readBlock(conn.get()) == block);
    }
    CHECK(SSL_write(conn.get(), "\x01", 1) == 1);
    echo.join();
    std::fprintf(stderr, "QUIC: verified TLS peer and 64 KiB echo on loopback\n");
}
