//! Process-isolated OPF worker: loads the privacy-filter GGUF once, then answers
//! fixed 32-byte control frames by writing 33-class log-probabilities straight
//! into the shared window slot.
//!
//! The transport is platform-abstracted (see `platform.hpp`): POSIX shared
//! memory plus a Unix domain socket, or Windows named shared memory plus a named
//! pipe. The frame layout and the slot layout are identical on both, so the
//! Rust supervisor is the same scheduler either way.

#include "pf.h"
#include "platform.hpp"
#include "shm_protocol.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <string>

namespace {

// Numerically stable per-token log_softmax over 33 BIOES classes directly into the slot.
bool compute_log_softmax_to_shm(const float *logits, float *out_logprobs, uint32_t n_tokens) noexcept {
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
#if !defined(_WIN32)
    std::signal(SIGPIPE, SIG_IGN);
#endif

    std::string socket_name;
    std::string shm_name;
    std::string model_path;
    std::string device = "cpu";
    int n_threads = 4;
    uint64_t worker_gen = 1;

    for (int i = 1; i + 1 < argc; i += 2) {
        std::string k = argv[i];
        std::string v = argv[i + 1];
        if (k == "--socket") socket_name = v;
        else if (k == "--shm") shm_name = v;
        else if (k == "--model") model_path = v;
        else if (k == "--device") device = v;
        else if (k == "--threads") n_threads = std::atoi(v.c_str());
        else if (k == "--gen") worker_gen = std::strtoull(v.c_str(), nullptr, 10);
    }

    if (socket_name.empty() || shm_name.empty() || model_path.empty()) {
        std::fprintf(stderr, "Usage: opf-worker --socket <name> --shm <name> --model <gguf> "
                             "[--device cpu|cuda|gpu] [--threads N] [--gen G]\n");
        return 2;
    }

    maskd_opf::platform::Shm shm;
    maskd_opf::platform::Server server;
    pf_ctx *ctx = nullptr;
    auto cleanup = [&]() {
        if (ctx != nullptr) {
            pf_free(ctx);
            ctx = nullptr;
        }
        maskd_opf::platform::server_close(server);
        maskd_opf::platform::shm_close(shm);
    };

    std::string err;
    if (!maskd_opf::platform::shm_attach(shm_name, shm, err)) {
        std::fprintf(stderr, "opf-worker: %s\n", err.c_str());
        return 3;
    }
    auto *slot = shm.slot;

    // Load the GGML privacy-filter context inside a strict noexcept boundary.
    try {
        ctx = pf_load(model_path.c_str(), device.c_str(), n_threads);
        if (ctx && pf_last_error(ctx) != nullptr && device == "gpu") {
            std::fprintf(stderr, "pf_load('gpu') fallback to 'cpu': %s\n", pf_last_error(ctx));
            pf_free(ctx);
            ctx = pf_load(model_path.c_str(), "cpu", n_threads);
        }
    } catch (const std::exception &ex) {
        std::fprintf(stderr, "pf_load exception: %s\n", ex.what());
        cleanup();
        return 5;
    } catch (...) {
        std::fprintf(stderr, "pf_load unknown exception\n");
        cleanup();
        return 5;
    }

    if (!ctx || pf_last_error(ctx) != nullptr) {
        std::fprintf(stderr, "pf_load failed: %s\n", ctx ? pf_last_error(ctx) : "null ctx");
        cleanup();
        return 6;
    }

    if (!maskd_opf::platform::server_listen(socket_name, server, err)) {
        std::fprintf(stderr, "opf-worker: %s\n", err.c_str());
        cleanup();
        return 9;
    }

    // Signal readiness to the parent: the endpoint exists and the model is loaded.
    std::fprintf(stdout, "READY gen=%llu\n", static_cast<unsigned long long>(worker_gen));
    std::fflush(stdout);

    int exit_code = 0;
    bool running = true;
    while (running) {
        maskd_opf::platform::Channel channel;
        if (!maskd_opf::platform::server_accept(server, channel, err)) {
            std::fprintf(stderr, "opf-worker: %s\n", err.c_str());
            exit_code = 7;
            break;
        }

        maskd_opf::UdsControlFrame req{};
        while (maskd_opf::platform::read_exact(channel, &req, sizeof(req))) {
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
                maskd_opf::platform::write_exact(channel, &resp, sizeof(resp));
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
                maskd_opf::platform::write_exact(channel, &resp, sizeof(resp));
                // Exit so the supervisor restarts a fresh worker on GGML errors.
                exit_code = 10;
                running = false;
                break;
            }

            bool ok = compute_log_softmax_to_shm(raw_logits, slot->logprobs, req.n_tokens);
            pf_buf_free(raw_logits);

            if (!ok) {
                resp.status = static_cast<uint32_t>(maskd_opf::Status::NonFiniteOutput);
                slot->status = resp.status;
                std::atomic_thread_fence(std::memory_order_release);
                maskd_opf::platform::write_exact(channel, &resp, sizeof(resp));
                exit_code = 11;
                running = false;
                break;
            }

            slot->n_tokens = req.n_tokens;
            slot->n_classes = maskd_opf::NUM_OPF_CLASSES;
            slot->status = static_cast<uint32_t>(maskd_opf::Status::Ok);
            std::atomic_thread_fence(std::memory_order_release);

            resp.status = static_cast<uint32_t>(maskd_opf::Status::Ok);
            if (!maskd_opf::platform::write_exact(channel, &resp, sizeof(resp))) {
                break;
            }
        }
        maskd_opf::platform::channel_close(channel);
    }

    cleanup();
    return exit_code;
}
