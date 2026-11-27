#include "pf.h"
#include "shm_protocol.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <string>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace {

static bool read_exact(int fd, void *buf, size_t n) {
    auto *p = static_cast<uint8_t *>(buf);
    size_t got = 0;
    while (got < n) {
        ssize_t r = ::read(fd, p + got, n - got);
        if (r == 0) return false;
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        got += static_cast<size_t>(r);
    }
    return true;
}

static bool write_exact(int fd, const void *buf, size_t n) {
    const auto *p = static_cast<const uint8_t *>(buf);
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = ::write(fd, p + sent, n - sent);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return false;
        }
        sent += static_cast<size_t>(w);
    }
    return true;
}

// Numerically stable per-token log_softmax over 33 BIOES classes directly into SHM slot.
static bool compute_log_softmax_to_shm(const float *logits, float *out_logprobs, uint32_t n_tokens) noexcept {
    constexpr uint32_t K = maskd_opf::NUM_OPF_CLASSES;
    for (uint32_t t = 0; t < n_tokens; ++t) {
        const float *row = logits + static_cast<size_t>(t) * K;
        float *dst = out_logprobs + static_cast<size_t>(t) * K;
        float max_v = row[0];
        if (!std::isfinite(max_v)) return false;
        for (uint32_t k = 1; k < K; ++k) {
            if (!std::isfinite(row[k])) return false;
            if (row[k] > max_v) max_v = row[k];
        }
        double sum_exp = 0.0;
        for (uint32_t k = 0; k < K; ++k) {
            sum_exp += std::exp(static_cast<double>(row[k] - max_v));
        }
        if (!(sum_exp > 0.0) || !std::isfinite(sum_exp)) return false;
        const float lse = max_v + static_cast<float>(std::log(sum_exp));
        for (uint32_t k = 0; k < K; ++k) {
            dst[k] = row[k] - lse;
        }
    }
    return true;
}

} // namespace

int main(int argc, char **argv) {
    std::signal(SIGPIPE, SIG_IGN);

    std::string uds_path;
    std::string shm_path;
    std::string model_path;
    std::string device = "cpu";
    int n_threads = 4;
    uint64_t worker_gen = 1;

    for (int i = 1; i + 1 < argc; i += 2) {
        std::string k = argv[i];
        std::string v = argv[i + 1];
        if (k == "--socket") uds_path = v;
        else if (k == "--shm") shm_path = v;
        else if (k == "--model") model_path = v;
        else if (k == "--device") device = v;
        else if (k == "--threads") n_threads = std::atoi(v.c_str());
        else if (k == "--gen") worker_gen = std::strtoull(v.c_str(), nullptr, 10);
    }

    if (uds_path.empty() || shm_path.empty() || model_path.empty()) {
        std::fprintf(stderr, "Usage: opf-worker --socket <path> --shm <path> --model <gguf> [--device cpu|cuda|gpu] [--threads N] [--gen G]\n");
        return 2;
    }

    int shm_fd = ::open(shm_path.c_str(), O_RDWR);
    if (shm_fd < 0) {
        std::perror("open shm");
        return 3;
    }

    void *shm_ptr = ::mmap(nullptr, sizeof(maskd_opf::ShmWindowSlot), PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    ::close(shm_fd);
    if (shm_ptr == MAP_FAILED) {
        std::perror("mmap shm");
        return 4;
    }
    auto *slot = static_cast<maskd_opf::ShmWindowSlot *>(shm_ptr);

    // Load GGML privacy-filter context inside strict noexcept boundary.
    pf_ctx *ctx = nullptr;
    try {
        ctx = pf_load(model_path.c_str(), device.c_str(), n_threads);
        if (ctx && pf_last_error(ctx) != nullptr && device == "gpu") {
            std::fprintf(stderr, "pf_load('gpu') fallback to 'cpu': %s\n", pf_last_error(ctx));
            pf_free(ctx);
            ctx = pf_load(model_path.c_str(), "cpu", n_threads);
        }
    } catch (const std::exception &ex) {
        std::fprintf(stderr, "pf_load exception: %s\n", ex.what());
        ::munmap(shm_ptr, sizeof(maskd_opf::ShmWindowSlot));
        return 5;
    } catch (...) {
        std::fprintf(stderr, "pf_load unknown exception\n");
        ::munmap(shm_ptr, sizeof(maskd_opf::ShmWindowSlot));
        return 5;
    }

    if (!ctx || pf_last_error(ctx) != nullptr) {
        std::fprintf(stderr, "pf_load failed: %s\n", ctx ? pf_last_error(ctx) : "null ctx");
        if (ctx) pf_free(ctx);
        ::munmap(shm_ptr, sizeof(maskd_opf::ShmWindowSlot));
        return 6;
    }

    // Bind Unix Domain Socket server
    ::unlink(uds_path.c_str());
    int srv_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv_fd < 0) {
        std::perror("socket");
        pf_free(ctx);
        ::munmap(shm_ptr, sizeof(maskd_opf::ShmWindowSlot));
        return 7;
    }

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (uds_path.size() >= sizeof(addr.sun_path)) {
        std::fprintf(stderr, "uds_path too long\n");
        ::close(srv_fd);
        pf_free(ctx);
        ::munmap(shm_ptr, sizeof(maskd_opf::ShmWindowSlot));
        return 8;
    }
    std::strncpy(addr.sun_path, uds_path.c_str(), sizeof(addr.sun_path) - 1);
    if (::bind(srv_fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 || ::listen(srv_fd, 8) != 0) {
        std::perror("bind/listen uds");
        ::close(srv_fd);
        pf_free(ctx);
        ::munmap(shm_ptr, sizeof(maskd_opf::ShmWindowSlot));
        return 9;
    }

    // Signal readiness to parent via stdout line
    std::fprintf(stdout, "READY gen=%llu\n", static_cast<unsigned long long>(worker_gen));
    std::fflush(stdout);

    int exit_code = 0;
    while (true) {
        int cli_fd = ::accept(srv_fd, nullptr, nullptr);
        if (cli_fd < 0) {
            if (errno == EINTR) continue;
            break;
        }

        maskd_opf::UdsControlFrame req{};
        while (read_exact(cli_fd, &req, sizeof(req))) {
            std::atomic_thread_fence(std::memory_order_acquire);

            maskd_opf::UdsControlFrame resp{};
            resp.magic = maskd_opf::SHM_MAGIC;
            resp.worker_gen = worker_gen;
            resp.task_id = req.task_id;
            resp.n_tokens = req.n_tokens;

            if (req.magic != maskd_opf::SHM_MAGIC ||
                req.worker_gen != worker_gen ||
                req.n_tokens == 0 ||
                req.n_tokens > maskd_opf::MAX_WINDOW_TOKENS ||
                slot->magic != maskd_opf::SHM_MAGIC ||
                slot->abi_version != maskd_opf::SHM_ABI_VERSION) {
                resp.status = static_cast<uint32_t>(maskd_opf::Status::InvalidHeader);
                slot->status = resp.status;
                write_exact(cli_fd, &resp, sizeof(resp));
                continue;
            }

            float *raw_logits = nullptr;
            int rc = -1;
            try {
                rc = pf_logits(ctx, slot->token_ids, static_cast<size_t>(req.n_tokens), &raw_logits);
            } catch (const std::exception &ex) {
                std::fprintf(stderr, "pf_logits exception: %s\n", ex.what());
                rc = -2;
            } catch (...) {
                std::fprintf(stderr, "pf_logits unknown exception\n");
                rc = -3;
            }

            if (rc != 0 || !raw_logits) {
                if (raw_logits) pf_buf_free(raw_logits);
                resp.status = static_cast<uint32_t>(maskd_opf::Status::InferenceError);
                slot->status = resp.status;
                std::atomic_thread_fence(std::memory_order_release);
                write_exact(cli_fd, &resp, sizeof(resp));
                // Exit cleanly so supervisor restarts fresh worker on GGML error
                exit_code = 10;
                ::close(cli_fd);
                goto shutdown;
            }

            bool ok = compute_log_softmax_to_shm(raw_logits, slot->logprobs, req.n_tokens);
            pf_buf_free(raw_logits);

            if (!ok) {
                resp.status = static_cast<uint32_t>(maskd_opf::Status::NonFiniteOutput);
                slot->status = resp.status;
                std::atomic_thread_fence(std::memory_order_release);
                write_exact(cli_fd, &resp, sizeof(resp));
                exit_code = 11;
                ::close(cli_fd);
                goto shutdown;
            }

            slot->n_tokens = req.n_tokens;
            slot->n_classes = maskd_opf::NUM_OPF_CLASSES;
            slot->status = static_cast<uint32_t>(maskd_opf::Status::Ok);
            std::atomic_thread_fence(std::memory_order_release);

            resp.status = static_cast<uint32_t>(maskd_opf::Status::Ok);
            if (!write_exact(cli_fd, &resp, sizeof(resp))) {
                break;
            }
        }
        ::close(cli_fd);
    }

shutdown:
    ::close(srv_fd);
    ::unlink(uds_path.c_str());
    pf_free(ctx);
    ::munmap(shm_ptr, sizeof(maskd_opf::ShmWindowSlot));
    return exit_code;
}
