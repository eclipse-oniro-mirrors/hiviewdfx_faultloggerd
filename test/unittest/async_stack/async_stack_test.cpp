/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <gtest/gtest.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <atomic>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include <dlfcn.h>
#include <fcntl.h>
#include <securec.h>
#include <sys/wait.h>
#include <unistd.h>
#include <iostream>
#include <chrono>
#include "async_stack.h"
#include "async_context_manager.h"
#include "dfx_test_util.h"
#include "elapsed_time.h"
#include "fp_unwinder.h"
#include "uv.h"

using namespace testing;
using namespace testing::ext;

#if defined(__aarch64__)
namespace {
using CollectFn = uint64_t(*)(uint64_t);
using SetFn = void(*)(uint64_t);
using ReleaseFn = void(*)(uint64_t);

std::atomic<int> g_eventHandlerSetCalls {0};
std::atomic<int> g_eventHandlerClearCalls {0};
CollectFn g_lastEventHandlerCollect = nullptr;
SetFn g_lastEventHandlerSetId = nullptr;
std::atomic<int> g_eventReleaseCalls {0};
std::atomic<int> g_ffrtReleaseCalls {0};
ReleaseFn g_lastEventRelease = nullptr;
ReleaseFn g_lastFfrtRelease = nullptr;

void ResetCallbackProbeState()
{
    g_eventHandlerSetCalls.store(0);
    g_eventHandlerClearCalls.store(0);
    g_lastEventHandlerCollect = nullptr;
    g_lastEventHandlerSetId = nullptr;
    g_eventReleaseCalls.store(0);
    g_ffrtReleaseCalls.store(0);
    g_lastEventRelease = nullptr;
    g_lastFfrtRelease = nullptr;
}
} // namespace

// Provide fake exported symbols so dlsym(RTLD_DEFAULT, "...") in async_stack.cpp can find them.
extern "C" __attribute__((visibility("default"))) void EventSetAsyncStackFunc(
    CollectFn collectAsyncStackFn, SetFn setStackIdFn)
{
    g_lastEventHandlerCollect = collectAsyncStackFn;
    g_lastEventHandlerSetId = setStackIdFn;
    if (collectAsyncStackFn == nullptr || setStackIdFn == nullptr) {
        g_eventHandlerClearCalls.fetch_add(1);
    } else {
        g_eventHandlerSetCalls.fetch_add(1);
    }
}

extern "C" __attribute__((visibility("default"))) void EventSetReleaseAsyncStackFunc(ReleaseFn releaseFn)
{
    g_lastEventRelease = releaseFn;
    g_eventReleaseCalls.fetch_add(1);
}

extern "C" __attribute__((visibility("default"))) void FFRTSetAsyncStackReleaseFunc(ReleaseFn releaseFn)
{
    g_lastFfrtRelease = releaseFn;
    g_ffrtReleaseCalls.fetch_add(1);
}
#endif

namespace OHOS {
namespace HiviewDFX {
#undef LOG_DOMAIN
#undef LOG_TAG
#define LOG_TAG "AsyncStackTest"
#define LOG_DOMAIN 0xD002D11

class AsyncStackTest : public testing::Test {};

#if defined(__aarch64__)
struct CacheVmaInfo {
    unsigned long long start = 0;
    unsigned long long end = 0;
    unsigned long long rssKb = 0;
};

static constexpr int VMA_ADDRESS_FIELD_COUNT = 2;
static constexpr int RSS_VALUE_FIELD_COUNT = 1;
static constexpr size_t RSS_PREFIX_LENGTH = 4;

static bool ReadMainCacheVmaInfo(CacheVmaInfo& info)
{
    std::ifstream smaps("/proc/self/smaps");
    std::string line;
    bool found = false;
    while (std::getline(smaps, line)) {
        unsigned long long start = 0;
        unsigned long long end = 0;
        if (line.find("main_thread_stack_id_cache") != std::string::npos &&
            sscanf_s(line.c_str(), "%llx-%llx", &start, &end) == VMA_ADDRESS_FIELD_COUNT) {
            info = {};
            info.start = start;
            info.end = end;
            found = true;
        } else if (found && line.compare(0, RSS_PREFIX_LENGTH, "Rss:") == 0) {
            return sscanf_s(line.c_str(), "Rss: %llu", &info.rssKb) == RSS_VALUE_FIELD_COUNT;
        }
    }
    return false;
}

bool IsNamedVmaVisible(const char* name)
{
    std::ifstream maps("/proc/self/maps");
    std::string line;
    while (std::getline(maps, line)) {
        if (line.find(name) != std::string::npos) {
            return true;
        }
    }
    return false;
}

using ForkTestFunc = int (*)();

enum ProfilerCacheTestResult {
    PROFILER_CACHE_TEST_OK = 0,
    PROFILER_CACHE_INIT_FAILED,
    PROFILER_CACHE_NOT_MAIN_THREAD,
    PROFILER_CACHE_INITIAL_VMA_MISSING,
    PROFILER_CACHE_INITIAL_SIZE_MISMATCH,
    PROFILER_CACHE_INITIAL_RSS_ZERO,
    PROFILER_CACHE_DISABLED_VMA_MISSING,
    PROFILER_CACHE_DISABLED_ADDRESS_CHANGED,
    PROFILER_CACHE_DISABLED_RSS_NOT_ZERO,
    PROFILER_CACHE_REUSED_VMA_MISSING,
    PROFILER_CACHE_REUSED_ADDRESS_CHANGED,
    PROFILER_CACHE_REUSED_RSS_ZERO,
    PROFILER_CACHE_DRAIN_VMA_MISSING,
    PROFILER_CACHE_DRAIN_RSS_NOT_ZERO,
    PROFILER_STACK_TABLE_VMA_MISSING,
    PROFILER_CACHE_SMAPS_READ_FAILED,
};

void ExpectForkTestSuccess(ForkTestFunc func)
{
    pid_t pid = fork();
    if (pid == 0) {
        _exit(func());
    }
    ASSERT_GT(pid, 0);
    int status = 0;
    ASSERT_EQ(waitpid(pid, &status, 0), pid);
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);
}
#endif

constexpr size_t BUFFER_SIZE = 64 * 1024;
char *g_stackTrace = new (std::nothrow) char[BUFFER_SIZE];
int g_result = -1;
static bool g_done = false;
#if defined(__aarch64__)
bool g_hidebugEnable = false;
#endif

NOINLINE static void WorkCallback(uv_work_t* req)
{
    g_result = DfxGetSubmitterStackLocal(g_stackTrace, BUFFER_SIZE);
}

NOINLINE static void AfterWorkCallback(uv_work_t* req, int status)
{
    if (!g_done) {
        uv_queue_work(req->loop, req, WorkCallback, AfterWorkCallback);
    }
}

static void TimerCallback(uv_timer_t* handle)
{
    g_done = true;
}

#if defined(__aarch64__)
static void TestHidebugCallbackFunc(bool enable)
{
    g_hidebugEnable = enable;
}
#endif
/**
 * @tc.name: AsyncStackTest001
 * @tc.desc: test GetAsyncStackLocal
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "AsyncStackTest001: start.";
    ASSERT_EQ(DfxGetSubmitterStackLocal(g_stackTrace, BUFFER_SIZE), -1);
    DfxInitAsyncStack();
    uv_timer_t timerHandle;
    uv_work_t work;
    uv_loop_t* loop = uv_default_loop();
    int timeout = 1000;
    uv_timer_init(loop, &timerHandle);
    uv_timer_start(&timerHandle, TimerCallback, timeout, 0);
    uv_queue_work(loop, &work, WorkCallback, AfterWorkCallback);
    uv_run(loop, UV_RUN_DEFAULT);
#if defined(__aarch64__)
    ASSERT_EQ(g_result, 0);
    std::string stackTrace = std::string(g_stackTrace);
    ASSERT_GT(stackTrace.size(), 0) << stackTrace;
#else
    ASSERT_EQ(g_result, -1);
#endif
    ASSERT_EQ(DfxGetSubmitterStackLocal(g_stackTrace, 0), -1);
    GTEST_LOG_(INFO) << "AsyncStackTest001: end.";
}

/**
 * @tc.name: AsyncStackTest002
 * @tc.desc: test DfxInitAsyncStack()
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest002, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "AsyncStackTest002: start.";
    bool res = DfxInitAsyncStack();
    GTEST_LOG_(INFO) << "res: " << res;
#if defined(__arm__)
    ASSERT_FALSE(res);
#elif defined(__aarch64__)
    ASSERT_TRUE(res);
#endif

    GTEST_LOG_(INFO) << "AsyncStackTest002: end.";
}

/**
 * @tc.name: AsyncStackTest003
 * @tc.desc: test DfxInitProfilerAsyncStack
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest003, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "AsyncStackTest003: start.";
    size_t size = 1024;
    void* buffer = malloc(size);
#if defined(__aarch64__)
    DfxSetHiDebugAsyncStackCallback(TestHidebugCallbackFunc);
#endif
    bool initOnce = DfxInitProfilerAsyncStack(buffer, size);
    GTEST_LOG_(INFO) << "initOnce: " << initOnce;
    bool initSecond = DfxInitProfilerAsyncStack(buffer, size);
    GTEST_LOG_(INFO) << "initSecond: " << initSecond;
#if defined(__aarch64__)
    ASSERT_TRUE(initOnce);
    ASSERT_FALSE(initSecond);
#endif
    DfxInitProfilerAsyncStack(nullptr, 0);
    free(buffer);
    GTEST_LOG_(INFO) << "AsyncStackTest003: end.";
}

/**
 * @tc.name: AsyncStackTest004
 * @tc.desc: test DfxSetAsyncStackType
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest004, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "AsyncStackTest004: start.";
#if defined(__aarch64__)
    uint64_t oldType = DfxSetAsyncStackType(ASYNC_TYPE_LIBUV_TIMER);
    GTEST_LOG_(INFO) << "oldType: " << oldType;
    ASSERT_EQ(oldType, DEFAULT_ASYNC_TYPE);
    DfxSetAsyncStackType(oldType);
#endif
    GTEST_LOG_(INFO) << "AsyncStackTest004: end.";
}

/**
 * @tc.name: AsyncStackTest005
 * @tc.desc: test DfxCollectStackWithDepth
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest005, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "AsyncStackTest005: start.";
#if defined(__aarch64__)
    size_t depth = 10;
    bool res = DfxInitAsyncStack();
    GTEST_LOG_(INFO) << "res: " << res;
    ASSERT_TRUE(res);
    uint64_t stackIdNotTragetType = DfxCollectStackWithDepth(ASYNC_TYPE_CUSTOMIZE, depth);
    GTEST_LOG_(INFO) << "stackIdNotTragetType: " << stackIdNotTragetType;
    uint64_t oldType = DfxSetAsyncStackType(ASYNC_TYPE_FFRT_POOL);
    uint64_t stackIdTragetType = DfxCollectStackWithDepth(ASYNC_TYPE_FFRT_POOL, depth);
    GTEST_LOG_(INFO) << "stackIdTragetType: " << stackIdTragetType;
    ASSERT_EQ(stackIdNotTragetType, 0);
    ASSERT_NE(stackIdTragetType, 0);
    DfxSetAsyncStackType(oldType);
#endif
    GTEST_LOG_(INFO) << "AsyncStackTest005: end.";
}

#if defined(__aarch64__)
int FinishProfilerCacheTest(uint64_t oldType, int result)
{
    DfxSetProfilerCacheEnabled(false);
    DfxSetAsyncStackType(oldType);
    return result;
}

int CheckInitialProfilerCacheVma(CacheVmaInfo& before)
{
    if (ReadMainCacheVmaInfo(before)) {
        return PROFILER_CACHE_TEST_OK;
    }
    if (!IsNamedVmaVisible("async_stack_table")) {
        return PROFILER_STACK_TABLE_VMA_MISSING;
    }
    if (IsNamedVmaVisible("main_thread_stack_id_cache")) {
        return PROFILER_CACHE_SMAPS_READ_FAILED;
    }
    return PROFILER_CACHE_INITIAL_VMA_MISSING;
}

int CheckProfilerCacheDisableAndReuse(uint64_t oldType, const CacheVmaInfo& before, size_t depth)
{
    DfxSetProfilerCacheEnabled(false);
    CacheVmaInfo disabled;
    if (!ReadMainCacheVmaInfo(disabled)) {
        return FinishProfilerCacheTest(oldType, PROFILER_CACHE_DISABLED_VMA_MISSING);
    }
    if (disabled.start != before.start || disabled.end != before.end) {
        return FinishProfilerCacheTest(oldType, PROFILER_CACHE_DISABLED_ADDRESS_CHANGED);
    }
    if (disabled.rssKb != 0) {
        return FinishProfilerCacheTest(oldType, PROFILER_CACHE_DISABLED_RSS_NOT_ZERO);
    }
    DfxSetProfilerCacheEnabled(true);
    (void)DfxCollectStackWithDepth(ASYNC_TYPE_LIBUV_QUEUE, depth);
    CacheVmaInfo reused;
    if (!ReadMainCacheVmaInfo(reused)) {
        return FinishProfilerCacheTest(oldType, PROFILER_CACHE_REUSED_VMA_MISSING);
    }
    if (reused.start != before.start || reused.end != before.end) {
        return FinishProfilerCacheTest(oldType, PROFILER_CACHE_REUSED_ADDRESS_CHANGED);
    }
    if (reused.rssKb == 0) {
        return FinishProfilerCacheTest(oldType, PROFILER_CACHE_REUSED_RSS_ZERO);
    }
    return FinishProfilerCacheTest(oldType, PROFILER_CACHE_TEST_OK);
}

int RunProfilerCacheMadviseAndReuse()
{
    DfxSetProfilerCacheEnabled(false);
    if (getpid() != gettid()) {
        return PROFILER_CACHE_NOT_MAIN_THREAD;
    }
    if (!DfxInitAsyncStack()) {
        return PROFILER_CACHE_INIT_FAILED;
    }
    uint64_t oldType = DfxSetAsyncStackType(ASYNC_TYPE_LIBUV_QUEUE);
    constexpr size_t depth = 10;
    DfxSetProfilerCacheEnabled(true);
    (void)DfxCollectStackWithDepth(ASYNC_TYPE_LIBUV_QUEUE, depth);
    CacheVmaInfo before;
    int initialResult = CheckInitialProfilerCacheVma(before);
    if (initialResult != PROFILER_CACHE_TEST_OK) {
        return FinishProfilerCacheTest(oldType, initialResult);
    }
    constexpr unsigned long long expectedCacheSize = 4ULL * 1024 * 1024;
    if (before.end - before.start != expectedCacheSize) {
        return FinishProfilerCacheTest(oldType, PROFILER_CACHE_INITIAL_SIZE_MISMATCH);
    }
    if (before.rssKb == 0) {
        return FinishProfilerCacheTest(oldType, PROFILER_CACHE_INITIAL_RSS_ZERO);
    }
    return CheckProfilerCacheDisableAndReuse(oldType, before, depth);
}
#endif

/**
 * @tc.name: ProfilerCacheMadviseAndReuse
 * @tc.desc: disabling releases physical pages and re-enabling reuses the named mapping
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, ProfilerCacheMadviseAndReuse, TestSize.Level2)
{
#if defined(__aarch64__)
    ExpectForkTestSuccess(RunProfilerCacheMadviseAndReuse);
#endif
}

#if defined(__aarch64__)
int RunProfilerCacheDisableDrainsActiveCollection()
{
    DfxSetProfilerCacheEnabled(false);
    if (getpid() != gettid()) {
        return PROFILER_CACHE_NOT_MAIN_THREAD;
    }
    if (!DfxInitAsyncStack()) {
        return PROFILER_CACHE_INIT_FAILED;
    }
    uint64_t oldType = DfxSetAsyncStackType(ASYNC_TYPE_LIBUV_QUEUE);
    constexpr size_t depth = 10;
    DfxSetProfilerCacheEnabled(true);
    (void)DfxCollectStackWithDepth(ASYNC_TYPE_LIBUV_QUEUE, depth);
    CacheVmaInfo before;
    int initialResult = CheckInitialProfilerCacheVma(before);
    if (initialResult != PROFILER_CACHE_TEST_OK) {
        return FinishProfilerCacheTest(oldType, initialResult);
    }
    std::atomic<bool> stopCollection{false};
    std::atomic<int> disableResult{PROFILER_CACHE_DRAIN_VMA_MISSING};
    std::thread controller([&stopCollection, &disableResult] {
        DfxSetProfilerCacheEnabled(false);
        CacheVmaInfo info;
        int result = PROFILER_CACHE_TEST_OK;
        if (!ReadMainCacheVmaInfo(info)) {
            result = PROFILER_CACHE_DRAIN_VMA_MISSING;
        } else if (info.rssKb != 0) {
            result = PROFILER_CACHE_DRAIN_RSS_NOT_ZERO;
        }
        disableResult.store(result, std::memory_order_release);
        stopCollection.store(true, std::memory_order_release);
    });
    while (!stopCollection.load(std::memory_order_acquire)) {
        (void)DfxCollectStackWithDepth(ASYNC_TYPE_LIBUV_QUEUE, depth);
    }
    controller.join();
    return FinishProfilerCacheTest(oldType, disableResult.load(std::memory_order_acquire));
}
#endif

/**
 * @tc.name: ProfilerCacheDisableDrainsActiveCollection
 * @tc.desc: disabling from another thread waits for active collection before releasing pages
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, ProfilerCacheDisableDrainsActiveCollection, TestSize.Level2)
{
#if defined(__aarch64__)
    ExpectForkTestSuccess(RunProfilerCacheDisableDrainsActiveCollection);
#endif
}

/**
 * @tc.name: AsyncStackTest006
 * @tc.desc: test incremental (un)register callbacks via DfxSetAsyncStackType
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest006, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "AsyncStackTest006: start.";
#if defined(__aarch64__)
    ResetCallbackProbeState();

    // Enable EVENTHANDLER should register non-null callbacks.
    (void)DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE | ASYNC_TYPE_EVENTHANDLER);
    ASSERT_EQ(g_eventHandlerSetCalls.load(), 1);
    ASSERT_NE(reinterpret_cast<void*>(g_lastEventHandlerCollect), nullptr);
    ASSERT_NE(reinterpret_cast<void*>(g_lastEventHandlerSetId), nullptr);

    // Disable EVENTHANDLER should clear callbacks.
    (void)DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);
    ASSERT_EQ(g_eventHandlerClearCalls.load(), 1);
    ASSERT_EQ(reinterpret_cast<void*>(g_lastEventHandlerCollect), nullptr);
    ASSERT_EQ(reinterpret_cast<void*>(g_lastEventHandlerSetId), nullptr);

    // Enable ASYNC_TYPE_ARKWEB
    uint64_t lastType = DfxSetAsyncStackType(ASYNC_TYPE_ARKWEB);
    ASSERT_EQ(lastType, DEFAULT_ASYNC_TYPE);

    // Disable ASYNC_TYPE_ARKWEB
    lastType = DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);
    ASSERT_EQ(lastType, ASYNC_TYPE_ARKWEB);

    // Enable ASYNC_TYPE_JSVM
    lastType = DfxSetAsyncStackType(ASYNC_TYPE_JSVM);
    ASSERT_EQ(lastType, DEFAULT_ASYNC_TYPE);

    // Disable ASYNC_TYPE_JSVM
    lastType = DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);
    ASSERT_EQ(lastType, ASYNC_TYPE_JSVM);
#endif
    GTEST_LOG_(INFO) << "AsyncStackTest006: end.";
}

/**
 * @tc.name: AsyncStackTest007
 * @tc.desc: test incremental (un)register callbacks via DfxSetAsyncStackType
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest007, TestSize.Level2)
{
#if defined(__aarch64__)
    GTEST_LOG_(INFO) << "AsyncStackTestWithChainedMode: start.";
    DfxInitAsyncStack();
    GTEST_LOG_(INFO) << "DfxCollectAsyncStack: start.";
    auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < 10000000; i++) {
        uint64_t stackId = DfxCollectAsyncStack(0);
        ReleaseAsyncContext(stackId);
    }
    auto end = std::chrono::steady_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start);
    GTEST_LOG_(INFO) << "DfxCollectAsyncStack: end. cost: " << duration.count() << "ns" << std::endl;

    GTEST_LOG_(INFO) << "DfxSetSubmitterStackId: start.";
    start = std::chrono::steady_clock::now();
    for (int i = 0; i < 10000000; i++) {
        uint64_t stackId = DfxCollectAsyncStack(0);
        DfxSetSubmitterStackId(stackId);
        DfxPopSubmitterStackId(stackId);
        ReleaseAsyncContext(stackId);
    }
    end = std::chrono::steady_clock::now();
    duration = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start);
    GTEST_LOG_(INFO) << "DfxSetSubmitterStackId: end. cost: " << duration.count() << "ns" << std::endl;

    GTEST_LOG_(INFO) << "GetCurrentChainedAsyncContext: start.";
    DfxCollectAsyncStack(0);
    DfxCollectAsyncStack(0);
    DfxCollectAsyncStack(0);
    DfxCollectAsyncStack(0);
    uint64_t stackId5 = DfxCollectAsyncStack(0);
    DfxSetSubmitterStackId(stackId5);
    start = std::chrono::steady_clock::now();
    for (int i = 0; i < 10000000; i++) {
        DfxAsyncCtx buffer[5];
        GetCurrentChainedAsyncContext(buffer, 5);
    }
    end = std::chrono::steady_clock::now();
    duration = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start);
    GTEST_LOG_(INFO) << "GetCurrentChainedAsyncContext: end. cost: " << duration.count() << "ns" << std::endl;
#endif
}

/**
 * @tc.name: AsyncStackTest008
 * @tc.desc: test incremental (un)register callbacks via DfxSetAsyncStackType
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest008, TestSize.Level2)
{
#if defined(__aarch64__)
    GTEST_LOG_(INFO) << "AsyncStackTestWithLastStackMode: start.";
    DfxInitAsyncStack();
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    auto curMode = GetAsyncStackMode();
    ASSERT_EQ(MODE_LAST_STACKTRACE, curMode);
    GTEST_LOG_(INFO) << "GetAsyncStackMode: " << curMode << "." << std::endl;
    GTEST_LOG_(INFO) << "DfxCollectAsyncStack: start.";
    auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < 10000000; i++) {
        uint64_t stackId = DfxCollectAsyncStack(0);
        ReleaseAsyncContext(stackId);
    }
    auto end = std::chrono::steady_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start);
    GTEST_LOG_(INFO) << "DfxCollectAsyncStack: end. cost: " << duration.count() << "ns" << std::endl;

    GTEST_LOG_(INFO) << "DfxSetSubmitterStackId: start.";
    start = std::chrono::steady_clock::now();
    for (int i = 0; i < 10000000; i++) {
        uint64_t stackId = DfxCollectAsyncStack(0);
        DfxSetSubmitterStackId(stackId);
        DfxSetSubmitterStackId(0);
        ReleaseAsyncContext(stackId);
    }
    end = std::chrono::steady_clock::now();
    duration = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start);
    GTEST_LOG_(INFO) << "DfxSetSubmitterStackId: end. cost: " << duration.count() << "ns" << std::endl;

    GTEST_LOG_(INFO) << "DfxGetSubmitterStackId: start.";
    uint64_t stackId = DfxCollectAsyncStack(0);
    DfxSetSubmitterStackId(stackId);
    start = std::chrono::steady_clock::now();
    for (int i = 0; i < 10000000; i++) {
        DfxGetSubmitterStackId();
    }
    end = std::chrono::steady_clock::now();
    duration = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start);
    GTEST_LOG_(INFO) << "DfxGetSubmitterStackId: end. cost: " << duration.count() << "ns" << std::endl;
#endif
}

/**
 * @tc.name: AsyncStackTest009
 * @tc.desc: test incremental (un)register callbacks via DfxSetAsyncStackType
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest009, TestSize.Level2)
{
#if defined(__aarch64__)
    DfxAsyncCtx buffer[5];
    uint64_t stackId = 0;
    bool init = DfxInitAsyncStack();
    ASSERT_TRUE(init);
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);

    DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);
    stackId = DfxCollectAsyncStack(ASYNC_TYPE_EVENTHANDLER);
    ASSERT_EQ(stackId, 0);

    stackId = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
    DfxSetSubmitterStackId(stackId);
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_EQ(buffer[0].type, ASYNC_TYPE_LIBUV_QUEUE);
    ASSERT_NE(buffer[0].id, 0);

    stackId = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_TIMER);
    DfxSetSubmitterStackId(stackId);
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_EQ(buffer[0].type, ASYNC_TYPE_LIBUV_TIMER);
    ASSERT_NE(buffer[0].id, 0);
    ASSERT_EQ(buffer[1].type, ASYNC_TYPE_LIBUV_QUEUE);
    ASSERT_NE(buffer[1].id, 0);

    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId);
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_EQ(buffer[0].type, ASYNC_TYPE_LIBUV_QUEUE);
    ASSERT_NE(buffer[0].id, 0);

    DfxSetAsyncStackType(ASYNC_TYPE_EVENTHANDLER);
    stackId = DfxCollectAsyncStack(ASYNC_TYPE_EVENTHANDLER);
    DfxSetSubmitterStackId(stackId);
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_EQ(buffer[0].type, ASYNC_TYPE_EVENTHANDLER);
    ASSERT_NE(buffer[0].id, 0);
    ASSERT_EQ(buffer[1].type, ASYNC_TYPE_LIBUV_QUEUE);
    ASSERT_NE(buffer[1].id, 0);

    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId);
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_EQ(buffer[0].type, 0);
    ASSERT_EQ(buffer[0].id, 0);
    
    DfxAsyncMode premode = SetAsyncStackMode(MODE_LAST_STACKTRACE);
    ASSERT_EQ(premode, MODE_CHAINED_STACKTRACE);
#endif
}

/**
 * @tc.name: AsyncStackTest010
 * @tc.desc: test SetChainedAsyncStackConfig with valid parameters
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest010, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "AsyncStackTest010: start.";
#if defined(__aarch64__)
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(5, 32, 64 * 1024);
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);
    uint64_t stackId = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
    DfxSetSubmitterStackId(stackId);
    DfxAsyncCtx buffer[5];
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    int count = GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_GE(count, 1);
    ASSERT_EQ(buffer[0].type, ASYNC_TYPE_LIBUV_QUEUE);
    ASSERT_NE(buffer[0].id, 0);
    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId);
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(10, 16, 64 * 1024);
#endif
    GTEST_LOG_(INFO) << "AsyncStackTest010: end.";
}

/**
 * @tc.name: AsyncStackTest011
 * @tc.desc: test SetChainedAsyncStackConfig clamps out-of-range maxLayer
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest011, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "AsyncStackTest011: start.";
#if defined(__aarch64__)
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(0, 16, 64 * 1024);
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);
    uint64_t stackId = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
    DfxSetSubmitterStackId(stackId);
    DfxAsyncCtx buffer[5];
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    int count = GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_GE(count, 1);
    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId);
    SetAsyncStackMode(MODE_LAST_STACKTRACE);

    SetChainedAsyncStackConfig(4294967295u, 16, 64 * 1024);
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    stackId = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
    DfxSetSubmitterStackId(stackId);
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    count = GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_GE(count, 1);
    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId);
    SetAsyncStackMode(MODE_LAST_STACKTRACE);

    SetChainedAsyncStackConfig(18, 16, 64 * 1024);
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    stackId = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
    DfxSetSubmitterStackId(stackId);
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    count = GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_GE(count, 1);
    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId);
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(10, 16, 64 * 1024);
#endif
    GTEST_LOG_(INFO) << "AsyncStackTest011: end.";
}

/**
 * @tc.name: AsyncStackTest012
 * @tc.desc: test SetChainedAsyncStackConfig clamps out-of-range maxStackDepth
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest012, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "AsyncStackTest012: start.";
#if defined(__aarch64__)
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(10, 0, 64 * 1024);
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);
    uint64_t stackId = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
    DfxSetSubmitterStackId(stackId);
    DfxAsyncCtx buffer[5];
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    int count = GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_GE(count, 1);
    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId);
    SetAsyncStackMode(MODE_LAST_STACKTRACE);

    SetChainedAsyncStackConfig(10, 257, 64 * 1024);
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    stackId = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
    DfxSetSubmitterStackId(stackId);
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    count = GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_GE(count, 1);
    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId);
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(10, 16, 64 * 1024);
#endif
    GTEST_LOG_(INFO) << "AsyncStackTest012: end.";
}

/**
 * @tc.name: AsyncStackTest013
 * @tc.desc: test SetChainedAsyncStackConfig clamps out-of-range maxChainPoolSize
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest013, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "AsyncStackTest013: start.";
#if defined(__aarch64__)
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(10, 16, 0);
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);
    uint64_t stackId = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
    DfxSetSubmitterStackId(stackId);
    DfxAsyncCtx buffer[5];
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    int count = GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_GE(count, 1);
    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId);
    SetAsyncStackMode(MODE_LAST_STACKTRACE);

    SetChainedAsyncStackConfig(17, 16, 5);
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    stackId = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
    DfxSetSubmitterStackId(stackId);
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    count = GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_GE(count, 1);
    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId);
    SetAsyncStackMode(MODE_LAST_STACKTRACE);

    SetChainedAsyncStackConfig(10, 16, 640 * 1024 + 1);
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    stackId = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
    DfxSetSubmitterStackId(stackId);
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    count = GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_GE(count, 1);
    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId);
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(10, 16, 64 * 1024);
#endif
    GTEST_LOG_(INFO) << "AsyncStackTest013: end.";
}

/**
 * @tc.name: AsyncStackTest014
 * @tc.desc: test manual mode switch triggers DeInit for reconfiguration
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest014, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "AsyncStackTest014: start.";
#if defined(__aarch64__)
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(10, 16, 64 * 1024);
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);
    ASSERT_EQ(GetAsyncStackMode(), MODE_CHAINED_STACKTRACE);

    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(5, 16, 32 * 1024);
    ASSERT_EQ(GetAsyncStackMode(), MODE_LAST_STACKTRACE);

    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    uint64_t stackId = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
    DfxSetSubmitterStackId(stackId);
    DfxAsyncCtx buffer[5];
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    int count = GetCurrentChainedAsyncContext(buffer, 5);
    ASSERT_GE(count, 1);
    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId);

    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(10, 16, 64 * 1024);
#endif
    GTEST_LOG_(INFO) << "AsyncStackTest014: end.";
}

/**
 * @tc.name: AsyncStackTest015
 * @tc.desc: test SetChainedAsyncStackConfig maxLayer limit
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest015, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "AsyncStackTest015: start.";
#if defined(__aarch64__)
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(3, 16, 64 * 1024);
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);

    uint64_t stackId1 = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
    DfxSetSubmitterStackId(stackId1);

    uint64_t stackId2 = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_TIMER);
    DfxSetSubmitterStackId(stackId2);

    uint64_t stackId3 = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
    DfxSetSubmitterStackId(stackId3);

    uint64_t stackId4 = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_TIMER);
    DfxSetSubmitterStackId(stackId4);

    DfxAsyncCtx buffer[10];
    (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    int count = GetCurrentChainedAsyncContext(buffer, 10);
    ASSERT_EQ(count, 3);
    ASSERT_EQ(buffer[0].type, ASYNC_TYPE_LIBUV_TIMER);
    ASSERT_NE(buffer[0].id, 0);

    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId4);
    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId3);
    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId2);
    DfxSetSubmitterStackId(0);
    ReleaseAsyncContext(stackId1);
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(10, 16, 64 * 1024);
#endif
    GTEST_LOG_(INFO) << "AsyncStackTest015: end.";
}

/**
 * @tc.name: AsyncStackTest016
 * @tc.desc: test concurrent GetCurrentChainedAsyncContext with SetAsyncStackMode DeInit/munmap
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest016, TestSize.Level2)
{
#if defined(__aarch64__)
    GTEST_LOG_(INFO) << "AsyncStackTest016: start.";
    ASSERT_TRUE(DfxInitAsyncStack());
    constexpr int ROUND_COUNT = 30;
    for (int round = 0; round < ROUND_COUNT; round++) {
        SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
        DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);
        std::atomic<bool> stopFlag{false};
        std::atomic<bool> started{false};
        auto reader = [&stopFlag, &started]() {
            uint64_t sid = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
            DfxSetSubmitterStackId(sid);
            started.store(true, std::memory_order_release);
            DfxAsyncCtx buffer[5];
            while (!stopFlag.load(std::memory_order_relaxed)) {
                (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
                GetCurrentChainedAsyncContext(buffer, 5);
            }
            DfxSetSubmitterStackId(0);
        };
        auto toggler = [&stopFlag, &started]() {
            while (!started.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            std::this_thread::yield();
            SetAsyncStackMode(MODE_LAST_STACKTRACE);
            SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
            stopFlag.store(true, std::memory_order_relaxed);
        };
        std::thread t0(reader);
        std::thread t1(toggler);
        t0.join();
        t1.join();
        SetAsyncStackMode(MODE_LAST_STACKTRACE);
    }
    GTEST_LOG_(INFO) << "AsyncStackTest016: survived " << ROUND_COUNT << " rounds.";
    SUCCEED();
    GTEST_LOG_(INFO) << "AsyncStackTest016: end.";
#endif
}

/**
 * @tc.name: AsyncStackTest017
 * @tc.desc: Multi-module concurrent stress: FFRT + libuv + eventhandler workers
 *           with profiler readers, verifying no UAF under heavy concurrency
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest017, TestSize.Level3)
{
#if defined(__aarch64__)
    GTEST_LOG_(INFO) << "AsyncStackTest017: start.";
    ASSERT_TRUE(DfxInitAsyncStack());
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE | ASYNC_TYPE_FFRT_POOL |
        ASYNC_TYPE_FFRT_QUEUE | ASYNC_TYPE_EVENTHANDLER);

    constexpr int THREADS_PER_MODULE = 4;
    constexpr int ITERATIONS = 5000;
    std::atomic<bool> stopFlag{false};
    std::atomic<int> totalOps{0};

    auto worker = [&stopFlag, &totalOps](uint64_t asyncType, int iterations) {
        for (int i = 0; i < iterations && !stopFlag.load(std::memory_order_relaxed); i++) {
            uint64_t stackId = DfxCollectAsyncStack(asyncType);
            if (stackId == 0) {
                continue;
            }
            DfxSetSubmitterStackId(stackId);
            DfxAsyncCtx buffer[MAX_ASYNC_CHAIN_LAYERS_LIMIT];
            GetCurrentChainedAsyncContext(buffer, sizeof(buffer) / sizeof(buffer[0]));
            DfxPopSubmitterStackId(stackId);
            ReleaseAsyncContext(stackId);
            totalOps.fetch_add(1, std::memory_order_relaxed);
        }
    };

    auto profilerReader = [&stopFlag](int iterations) {
        DfxAsyncCtx buffer[MAX_ASYNC_CHAIN_LAYERS_LIMIT];
        for (int i = 0; i < iterations && !stopFlag.load(std::memory_order_relaxed); i++) {
            (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
            GetCurrentChainedAsyncContext(buffer, sizeof(buffer) / sizeof(buffer[0]));
        }
    };

    std::vector<std::thread> threads;
    for (int i = 0; i < THREADS_PER_MODULE; i++) {
        threads.emplace_back(worker, ASYNC_TYPE_FFRT_POOL, ITERATIONS);
        threads.emplace_back(worker, ASYNC_TYPE_LIBUV_QUEUE, ITERATIONS);
        threads.emplace_back(worker, ASYNC_TYPE_EVENTHANDLER, ITERATIONS);
        threads.emplace_back(profilerReader, ITERATIONS);
    }
    for (auto& t : threads) {
        t.join();
    }

    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);
    GTEST_LOG_(INFO) << "AsyncStackTest017: survived, totalOps=" << totalOps.load();
    SUCCEED();
    GTEST_LOG_(INFO) << "AsyncStackTest017: end.";
#endif
}

#if defined(__aarch64__)
namespace {
void ConcurrentToggleWorker(uint64_t asyncType, std::atomic<bool>* stopFlag,
    std::atomic<bool>* started)
{
    uint64_t stackId = DfxCollectAsyncStack(asyncType);
    if (stackId != 0) {
        DfxSetSubmitterStackId(stackId);
    }
    started->store(true, std::memory_order_release);
    while (!stopFlag->load(std::memory_order_relaxed)) {
        DfxAsyncCtx buffer[MAX_ASYNC_CHAIN_LAYERS_LIMIT];
        GetCurrentChainedAsyncContext(buffer, sizeof(buffer) / sizeof(buffer[0]));
        if (stackId != 0) {
            DfxPopSubmitterStackId(stackId);
            ReleaseAsyncContext(stackId);
        }
        stackId = DfxCollectAsyncStack(asyncType);
        if (stackId != 0) {
            DfxSetSubmitterStackId(stackId);
        }
    }
    if (stackId != 0) {
        DfxPopSubmitterStackId(stackId);
        ReleaseAsyncContext(stackId);
    }
}

void ConcurrentToggleReader(std::atomic<bool>* stopFlag, std::atomic<bool>* started)
{
    started->store(true, std::memory_order_release);
    DfxAsyncCtx buffer[MAX_ASYNC_CHAIN_LAYERS_LIMIT];
    while (!stopFlag->load(std::memory_order_relaxed)) {
        (void)memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
        GetCurrentChainedAsyncContext(buffer, sizeof(buffer) / sizeof(buffer[0]));
    }
}

void ConcurrentToggler(std::atomic<bool>* stopFlag, std::atomic<bool>* started,
    std::chrono::steady_clock::time_point deadline)
{
    while (!started->load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }
    while (std::chrono::steady_clock::now() < deadline) {
        SetAsyncStackMode(MODE_LAST_STACKTRACE);
        SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    }
    stopFlag->store(true, std::memory_order_relaxed);
}

void ConcurrentLongWorker(std::atomic<bool>* stopFlag, std::atomic<int>* totalOps)
{
    uint64_t stackId = DfxCollectAsyncStack(ASYNC_TYPE_FFRT_POOL);
    if (stackId != 0) {
        DfxSetSubmitterStackId(stackId);
    }
    DfxAsyncCtx buffer[MAX_ASYNC_CHAIN_LAYERS_LIMIT];
    while (!stopFlag->load(std::memory_order_relaxed)) {
        GetCurrentChainedAsyncContext(buffer, sizeof(buffer) / sizeof(buffer[0]));
        totalOps->fetch_add(1, std::memory_order_relaxed);
    }
    if (stackId != 0) {
        DfxPopSubmitterStackId(stackId);
        ReleaseAsyncContext(stackId);
    }
}

void ConcurrentShortWorker(std::atomic<int>* totalOps, int iterations)
{
    for (int i = 0; i < iterations; i++) {
        uint64_t stackId = DfxCollectAsyncStack(ASYNC_TYPE_FFRT_POOL);
        if (stackId == 0) {
            continue;
        }
        DfxSetSubmitterStackId(stackId);
        DfxAsyncCtx buffer[MAX_ASYNC_CHAIN_LAYERS_LIMIT];
        GetCurrentChainedAsyncContext(buffer, sizeof(buffer) / sizeof(buffer[0]));
        DfxPopSubmitterStackId(stackId);
        ReleaseAsyncContext(stackId);
    }
    totalOps->fetch_add(1, std::memory_order_relaxed);
}
} // namespace
#endif

/**
 * @tc.name: AsyncStackTest018
 * @tc.desc: Concurrent mode toggle (DeInit/munmap) with ongoing
 *           collect/set/pop/release/read operations, verifying no UAF
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest018, TestSize.Level3)
{
#if defined(__aarch64__)
    GTEST_LOG_(INFO) << "AsyncStackTest018: start.";
    ASSERT_TRUE(DfxInitAsyncStack());
    constexpr int ROUNDS = 30;
    constexpr int DURATION_MS = 200;
    for (int round = 0; round < ROUNDS; round++) {
        SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
        DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE | ASYNC_TYPE_FFRT_POOL |
            ASYNC_TYPE_FFRT_QUEUE | ASYNC_TYPE_EVENTHANDLER);
        auto deadline = std::chrono::steady_clock::now() +
            std::chrono::milliseconds(DURATION_MS);
        std::atomic<bool> stopFlag{false};
        std::atomic<bool> started{false};
        std::vector<std::thread> threads;
        threads.emplace_back(ConcurrentToggleWorker, ASYNC_TYPE_FFRT_POOL, &stopFlag, &started);
        threads.emplace_back(ConcurrentToggleWorker, ASYNC_TYPE_LIBUV_QUEUE, &stopFlag, &started);
        threads.emplace_back(ConcurrentToggleWorker, ASYNC_TYPE_EVENTHANDLER, &stopFlag, &started);
        threads.emplace_back(ConcurrentToggleReader, &stopFlag, &started);
        threads.emplace_back(ConcurrentToggleReader, &stopFlag, &started);
        threads.emplace_back(ConcurrentToggler, &stopFlag, &started, deadline);
        for (auto& t : threads) {
            t.join();
        }
        SetAsyncStackMode(MODE_LAST_STACKTRACE);
    }
    DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);
    GTEST_LOG_(INFO) << "AsyncStackTest018: survived " << ROUNDS << " rounds.";
    SUCCEED();
    GTEST_LOG_(INFO) << "AsyncStackTest018: end.";
#endif
}

/**
 * @tc.name: AsyncStackTest019
 * @tc.desc: Short-lived threads exiting (triggering TLS destructor) concurrent
 *           with long-lived workers, verifying thread context pool safety
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest019, TestSize.Level3)
{
#if defined(__aarch64__)
    GTEST_LOG_(INFO) << "AsyncStackTest019: start.";
    ASSERT_TRUE(DfxInitAsyncStack());
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE | ASYNC_TYPE_FFRT_POOL);
    constexpr int SHORT_THREADS = 200;
    constexpr int SHORT_ITERS = 50;
    std::atomic<bool> stopFlag{false};
    std::atomic<int> totalOps{0};
    std::thread longThread(ConcurrentLongWorker, &stopFlag, &totalOps);
    std::vector<std::thread> shortThreads;
    for (int i = 0; i < SHORT_THREADS; i++) {
        shortThreads.emplace_back(ConcurrentShortWorker, &totalOps, SHORT_ITERS);
    }
    for (auto& t : shortThreads) {
        t.join();
    }
    stopFlag.store(true, std::memory_order_relaxed);
    longThread.join();
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);
    GTEST_LOG_(INFO) << "AsyncStackTest019: survived, totalOps=" << totalOps.load();
    SUCCEED();
    GTEST_LOG_(INFO) << "AsyncStackTest019: end.";
#endif
}

/**
 * @tc.name: AsyncStackTest020
 * @tc.desc: Pool exhaustion stress: small pool with many threads collecting
 *           simultaneously, verifying no double-free or pool corruption
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest020, TestSize.Level3)
{
#if defined(__aarch64__)
    GTEST_LOG_(INFO) << "AsyncStackTest020: start.";
    ASSERT_TRUE(DfxInitAsyncStack());
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(10, 16, 4);
    SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    DfxSetAsyncStackType(DEFAULT_ASYNC_TYPE);

    constexpr int THREAD_COUNT = 32;
    constexpr int ITERATIONS = 200;
    std::atomic<int> collectSuccess{0};
    std::atomic<int> collectFail{0};

    auto worker = [&collectSuccess, &collectFail](int iterations) {
        for (int i = 0; i < iterations; i++) {
            uint64_t stackId = DfxCollectAsyncStack(ASYNC_TYPE_LIBUV_QUEUE);
            if (stackId == 0) {
                collectFail.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            DfxSetSubmitterStackId(stackId);
            DfxAsyncCtx buffer[MAX_ASYNC_CHAIN_LAYERS_LIMIT];
            GetCurrentChainedAsyncContext(buffer, sizeof(buffer) / sizeof(buffer[0]));
            DfxPopSubmitterStackId(stackId);
            ReleaseAsyncContext(stackId);
            collectSuccess.fetch_add(1, std::memory_order_relaxed);
        }
    };

    std::vector<std::thread> threads;
    for (int i = 0; i < THREAD_COUNT; i++) {
        threads.emplace_back(worker, ITERATIONS);
    }
    for (auto& t : threads) {
        t.join();
    }

    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    SetChainedAsyncStackConfig(10, 16, 64 * 1024);
    int success = collectSuccess.load();
    int fail = collectFail.load();
    GTEST_LOG_(INFO) << "AsyncStackTest020: success=" << success << " fail=" << fail;
    ASSERT_EQ(success + fail, THREAD_COUNT * ITERATIONS);
    ASSERT_GT(fail, 0) << "pool exhaustion path should be exercised";
    SUCCEED();
    GTEST_LOG_(INFO) << "AsyncStackTest020: end.";
#endif
}

/**
 * @tc.name: AsyncStackTest021
 * @tc.desc: test DfxExchangeSampleMode
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest021, TestSize.Level2)
{
#if defined(__aarch64__)
    GTEST_LOG_(INFO) << "AsyncStackTest021: start.";
    SampleMode lastMode = DfxExchangeSampleMode(SAMPLE_MODE_NONE);
    ASSERT_TRUE(lastMode == SAMPLE_MODE_NONE || lastMode == SAMPLE_MODE_FULL ||
        lastMode == SAMPLE_MODE_SAMPLED);
    SampleMode currentMode = DfxExchangeSampleMode(lastMode);
    ASSERT_EQ(currentMode, SAMPLE_MODE_NONE);
    GTEST_LOG_(INFO) << "AsyncStackTest021: lastMode=" << static_cast<int>(lastMode);
    GTEST_LOG_(INFO) << "AsyncStackTest021: end.";
#endif
}

/**
 * @tc.name: AsyncStackTest022
 * @tc.desc: test chained mode registers dlsym-resolved release callbacks and early-return branch
 * @tc.type: FUNC
 */
HWTEST_F(AsyncStackTest, AsyncStackTest022, TestSize.Level2)
{
#if defined(__aarch64__)
    GTEST_LOG_(INFO) << "AsyncStackTest022: start.";
    DfxInitAsyncStack();
    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    // libuv provides the uv hooks; Event/FFRT release hooks resolve to fakes in this binary.
    ASSERT_NE(dlsym(RTLD_DEFAULT, "LibuvSetAsyncStackFunc"), nullptr);
    ASSERT_NE(dlsym(RTLD_DEFAULT, "LibuvSetReleaseAsyncContextFunc"), nullptr);

    ResetCallbackProbeState();
    DfxAsyncMode prev = SetAsyncStackMode(MODE_CHAINED_STACKTRACE);
    ASSERT_EQ(prev, MODE_LAST_STACKTRACE);
    ASSERT_EQ(GetAsyncStackMode(), MODE_CHAINED_STACKTRACE);
    ASSERT_EQ(g_eventReleaseCalls.load(), 1);
    ASSERT_EQ(g_lastEventRelease, &ReleaseAsyncContext);
    ASSERT_EQ(g_ffrtReleaseCalls.load(), 1);
    ASSERT_EQ(g_lastFfrtRelease, &ReleaseAsyncContext);

    // same-mode switch takes the early-return branch without re-registering callbacks
    ASSERT_EQ(SetAsyncStackMode(MODE_CHAINED_STACKTRACE), MODE_CHAINED_STACKTRACE);
    ASSERT_EQ(g_eventReleaseCalls.load(), 1);
    ASSERT_EQ(g_ffrtReleaseCalls.load(), 1);

    SetAsyncStackMode(MODE_LAST_STACKTRACE);
    GTEST_LOG_(INFO) << "AsyncStackTest022: end.";
#endif
}
} // namespace HiviewDFX
} // namespace OHOS
