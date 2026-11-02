#include "xc_auth/PipeClient.h"

#include <vector>

namespace xc::auth {
namespace {

constexpr DWORD ReconnectDelayMs = 500;
constexpr DWORD WriteTimeoutMs = 5'000;
constexpr size_t MaxMessageBytes = 65'536;

} // namespace

PipeClient::~PipeClient()
{
    Stop();
}

bool PipeClient::Start(std::wstring pipeName, ConnectedCallback connected,
    MessageCallback message, DisconnectedCallback disconnected)
{
    if (pipeName.empty()) return false;
    if (running_.exchange(true)) return true;
    workerStopped_.store(false);
    pipeName_ = std::move(pipeName);
    connectedCallback_ = std::move(connected);
    messageCallback_ = std::move(message);
    disconnectedCallback_ = std::move(disconnected);
    try {
        worker_ = std::thread(&PipeClient::Worker, this);
    }
    catch (...) {
        running_.store(false);
        workerStopped_.store(true);
        return false;
    }
    return true;
}

void PipeClient::Stop()
{
    if (!running_.exchange(false) && !worker_.joinable()) return;
    ClosePipe();
    if (worker_.joinable() && worker_.get_id() != std::this_thread::get_id()) worker_.join();
    connected_.store(false);
    workerStopped_.store(true);
}

void PipeClient::ClosePipe()
{
    std::lock_guard<std::mutex> lock(pipeMutex_);
    if (pipe_ == INVALID_HANDLE_VALUE) return;
    CancelIoEx(pipe_, nullptr);
    CloseHandle(pipe_);
    pipe_ = INVALID_HANDLE_VALUE;
    connected_.store(false);
}

bool PipeClient::Send(const std::string& message)
{
    if (message.empty() || message.size() > MaxMessageBytes) return false;
    std::lock_guard<std::mutex> writeLock(writeMutex_);
    const std::string framed = message + "\n";
    OVERLAPPED overlapped{};
    overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!overlapped.hEvent) return false;

    HANDLE pipe = INVALID_HANDLE_VALUE;
    DWORD written = 0;
    BOOL completed = FALSE;
    DWORD error = ERROR_SUCCESS;
    {
        std::lock_guard<std::mutex> pipeLock(pipeMutex_);
        if (!connected_.load() || pipe_ == INVALID_HANDLE_VALUE) {
            CloseHandle(overlapped.hEvent);
            return false;
        }
        pipe = pipe_;
        completed = WriteFile(pipe, framed.data(), static_cast<DWORD>(framed.size()),
            &written, &overlapped);
        if (!completed) error = GetLastError();
    }

    if (!completed && error == ERROR_IO_PENDING) {
        const DWORD wait = WaitForSingleObject(overlapped.hEvent, WriteTimeoutMs);
        if (wait == WAIT_OBJECT_0) {
            completed = GetOverlappedResult(pipe, &overlapped, &written, FALSE);
        } else {
            std::lock_guard<std::mutex> pipeLock(pipeMutex_);
            if (pipe_ == pipe) {
                CancelIoEx(pipe, &overlapped);
                WaitForSingleObject(overlapped.hEvent, INFINITE);
            }
        }
    }

    CloseHandle(overlapped.hEvent);
    return completed && written == framed.size();
}

bool PipeClient::ReadMessage(std::string& message)
{
    message.clear();
    std::vector<char> buffer(MaxMessageBytes + 2);
    HANDLE pipe = INVALID_HANDLE_VALUE;
    {
        std::lock_guard<std::mutex> lock(pipeMutex_);
        pipe = pipe_;
    }
    if (pipe == INVALID_HANDLE_VALUE) return false;

    OVERLAPPED overlapped{};
    overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!overlapped.hEvent) return false;
    DWORD bytesRead = 0;
    BOOL completed = ReadFile(pipe, buffer.data(), static_cast<DWORD>(buffer.size()),
        &bytesRead, &overlapped);
    if (!completed && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(overlapped.hEvent, INFINITE) == WAIT_OBJECT_0)
            completed = GetOverlappedResult(pipe, &overlapped, &bytesRead, FALSE);
    }
    CloseHandle(overlapped.hEvent);
    if (!completed || bytesRead == 0 || bytesRead > MaxMessageBytes + 1) return false;
    message.assign(buffer.data(), bytesRead);
    while (!message.empty() && (message.back() == '\r' || message.back() == '\n'))
        message.pop_back();
    return !message.empty() && message.size() <= MaxMessageBytes;
}

void PipeClient::Worker()
{
    while (running_.load()) {
        if (!WaitNamedPipeW(pipeName_.c_str(), 1'000)) {
            if (running_.load()) Sleep(ReconnectDelayMs);
            continue;
        }
        HANDLE pipe = CreateFileW(pipeName_.c_str(), GENERIC_READ | GENERIC_WRITE,
            0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            if (running_.load()) Sleep(ReconnectDelayMs);
            continue;
        }
        DWORD mode = PIPE_READMODE_MESSAGE;
        if (!SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr)) {
            CloseHandle(pipe);
            continue;
        }
        {
            std::lock_guard<std::mutex> lock(pipeMutex_);
            if (!running_.load()) {
                CloseHandle(pipe);
                break;
            }
            pipe_ = pipe;
            connected_.store(true);
        }
        if (connectedCallback_) connectedCallback_();

        DWORD error = ERROR_SUCCESS;
        while (running_.load() && connected_.load()) {
            std::string message;
            if (!ReadMessage(message)) {
                error = GetLastError();
                break;
            }
            if (messageCallback_) messageCallback_(message);
        }
        ClosePipe();
        if (running_.load() && disconnectedCallback_) disconnectedCallback_(error);
        if (running_.load()) Sleep(ReconnectDelayMs);
    }
    connected_.store(false);
    workerStopped_.store(true);
}

} // namespace xc::auth
