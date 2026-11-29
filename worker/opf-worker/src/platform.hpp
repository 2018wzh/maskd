#ifndef MASKD_OPF_PLATFORM_HPP
#define MASKD_OPF_PLATFORM_HPP

// Transport abstraction for the control channel and the zero-copy window buffer.
//
// The wire protocol is identical on every platform: a fixed-size
// `maskd_opf::ShmWindowSlot` shared buffer plus 32-byte `UdsControlFrame`
// messages over a byte stream. Only the primitives differ:
//
//   POSIX   : shm_open/mmap + Unix domain socket (AF_UNIX)
//   Windows : named shared memory (CreateFileMapping) + named pipe
//
// The parent (Rust) passes `--shm <name>` and `--socket <name>`; on Windows both
// are kernel object names (`Local\...` and `\\.\pipe\...`) rather than paths.

#include "shm_protocol.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace maskd_opf {
namespace platform {

/// One mapped window slot shared with the parent process.
struct Shm {
    ShmWindowSlot *slot = nullptr;
#if defined(_WIN32)
    HANDLE mapping = nullptr;
    void *base = nullptr;
#else
    void *base = nullptr;
    std::size_t size = 0;
#endif
};

/// One accepted control connection.
struct Channel {
#if defined(_WIN32)
    HANDLE pipe = INVALID_HANDLE_VALUE;
#else
    int fd = -1;
#endif
};

/// Listening endpoint that yields [`Channel`]s, one client at a time.
struct Server {
#if defined(_WIN32)
    std::wstring pipe_name;
    HANDLE pending = INVALID_HANDLE_VALUE;
#else
    int fd = -1;
    std::string path;
#endif
};

#if defined(_WIN32)

inline std::wstring widen(const std::string &text) {
    if (text.empty()) return std::wstring();
    int needed = ::MultiByteToWideChar(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), nullptr, 0);
    if (needed <= 0) return std::wstring();
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), wide.data(), needed);
    return wide;
}

/// Attach to the window buffer the parent created.
inline bool shm_attach(const std::string &name, Shm &out, std::string &err) {
    std::wstring wide = widen(name);
    HANDLE mapping = ::OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, wide.c_str());
    if (mapping == nullptr) {
        err = "OpenFileMapping failed: " + std::to_string(::GetLastError());
        return false;
    }
    void *base = ::MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(ShmWindowSlot));
    if (base == nullptr) {
        err = "MapViewOfFile failed: " + std::to_string(::GetLastError());
        ::CloseHandle(mapping);
        return false;
    }
    out.mapping = mapping;
    out.base = base;
    out.slot = static_cast<ShmWindowSlot *>(base);
    return true;
}

inline void shm_close(Shm &shm) {
    if (shm.base != nullptr) ::UnmapViewOfFile(shm.base);
    if (shm.mapping != nullptr) ::CloseHandle(shm.mapping);
    shm = Shm{};
}

/// Create one listening pipe instance. A client may connect as soon as this
/// returns, which is why the worker prints its readiness banner afterwards.
inline bool create_pipe_instance(Server &server, std::string &err) {
    HANDLE pipe = ::CreateNamedPipeW(
        server.pipe_name.c_str(),
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        PIPE_UNLIMITED_INSTANCES,
        static_cast<DWORD>(sizeof(UdsControlFrame) * 4),
        static_cast<DWORD>(sizeof(UdsControlFrame) * 4),
        0,
        nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        err = "CreateNamedPipe failed: " + std::to_string(::GetLastError());
        return false;
    }
    server.pending = pipe;
    return true;
}

inline bool server_listen(const std::string &name, Server &out, std::string &err) {
    out.pipe_name = widen(name);
    out.pending = INVALID_HANDLE_VALUE;
    return create_pipe_instance(out, err);
}

/// Wait for one client; returns false when the server handle is unusable.
inline bool server_accept(Server &server, Channel &out, std::string &err) {
    if (server.pending == INVALID_HANDLE_VALUE && !create_pipe_instance(server, err)) {
        return false;
    }
    BOOL connected = ::ConnectNamedPipe(server.pending, nullptr) != 0
        || ::GetLastError() == ERROR_PIPE_CONNECTED;
    if (!connected) {
        err = "ConnectNamedPipe failed: " + std::to_string(::GetLastError());
        return false;
    }
    out.pipe = server.pending;
    // Ownership moved to the caller; the next accept creates a fresh instance.
    server.pending = INVALID_HANDLE_VALUE;
    return true;
}

inline void server_close(Server &server) {
    if (server.pending != INVALID_HANDLE_VALUE) ::CloseHandle(server.pending);
    server = Server{};
}

inline void channel_close(Channel &channel) {
    if (channel.pipe != INVALID_HANDLE_VALUE) ::CloseHandle(channel.pipe);
    channel = Channel{};
}

inline bool read_exact(Channel &channel, void *buf, std::size_t n) {
    auto *p = static_cast<std::uint8_t *>(buf);
    std::size_t got = 0;
    while (got < n) {
        DWORD chunk = 0;
        if (!::ReadFile(channel.pipe, p + got, static_cast<DWORD>(n - got), &chunk, nullptr)) {
            if (::GetLastError() == ERROR_MORE_DATA) return false;
            return false;
        }
        if (chunk == 0) return false;
        got += chunk;
    }
    return true;
}

inline bool write_exact(Channel &channel, const void *buf, std::size_t n) {
    const auto *p = static_cast<const std::uint8_t *>(buf);
    std::size_t sent = 0;
    while (sent < n) {
        DWORD chunk = 0;
        if (!::WriteFile(channel.pipe, p + sent, static_cast<DWORD>(n - sent), &chunk, nullptr)) return false;
        if (chunk == 0) return false;
        sent += chunk;
    }
    return true;
}

#else // POSIX

inline bool shm_attach(const std::string &name, Shm &out, std::string &err) {
    const std::size_t size = sizeof(ShmWindowSlot);
    int fd = ::open(name.c_str(), O_RDWR);
    if (fd < 0) {
        err = std::string("open shm failed: ") + std::strerror(errno);
        return false;
    }
    void *base = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    ::close(fd);
    if (base == MAP_FAILED) {
        err = std::string("mmap shm failed: ") + std::strerror(errno);
        return false;
    }
    out.base = base;
    out.size = size;
    out.slot = static_cast<ShmWindowSlot *>(base);
    return true;
}

inline void shm_close(Shm &shm) {
    if (shm.base != nullptr) ::munmap(shm.base, sizeof(ShmWindowSlot));
    shm = Shm{};
}

inline bool server_listen(const std::string &name, Server &out, std::string &err) {
    ::unlink(name.c_str());
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        err = std::string("socket failed: ") + std::strerror(errno);
        return false;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (name.size() >= sizeof(addr.sun_path)) {
        err = "socket path too long";
        ::close(fd);
        return false;
    }
    std::strncpy(addr.sun_path, name.c_str(), sizeof(addr.sun_path) - 1);
    if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 || ::listen(fd, 8) != 0) {
        err = std::string("bind/listen failed: ") + std::strerror(errno);
        ::close(fd);
        return false;
    }
    out.fd = fd;
    out.path = name;
    return true;
}

inline bool server_accept(Server &server, Channel &out, std::string &err) {
    for (;;) {
        int fd = ::accept(server.fd, nullptr, nullptr);
        if (fd < 0) {
            if (errno == EINTR) continue;
            err = std::string("accept failed: ") + std::strerror(errno);
            return false;
        }
        out.fd = fd;
        return true;
    }
}

inline void server_close(Server &server) {
    if (server.fd >= 0) ::close(server.fd);
    if (!server.path.empty()) ::unlink(server.path.c_str());
    server = Server{};
}

inline void channel_close(Channel &channel) {
    if (channel.fd >= 0) ::close(channel.fd);
    channel = Channel{};
}

inline bool read_exact(Channel &channel, void *buf, std::size_t n) {
    auto *p = static_cast<std::uint8_t *>(buf);
    std::size_t got = 0;
    while (got < n) {
        ssize_t r = ::read(channel.fd, p + got, n - got);
        if (r == 0) return false;
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        got += static_cast<std::size_t>(r);
    }
    return true;
}

inline bool write_exact(Channel &channel, const void *buf, std::size_t n) {
    const auto *p = static_cast<const std::uint8_t *>(buf);
    std::size_t sent = 0;
    while (sent < n) {
        ssize_t w = ::write(channel.fd, p + sent, n - sent);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return false;
        }
        sent += static_cast<std::size_t>(w);
    }
    return true;
}

#endif

} // namespace platform
} // namespace maskd_opf

#endif
