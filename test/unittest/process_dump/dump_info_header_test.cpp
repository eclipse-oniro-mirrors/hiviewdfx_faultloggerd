/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <gtest/gtest.h>
#include <string>
#include <unistd.h>
#include <vector>

#include "dfx_buffer_writer.h"
#include "dfx_cutil.h"
#include "dfx_define.h"
#include "dfx_test_util.h"
#include "dfx_util.h"
#include "dump_utils.h"
#include "decorative_dump_info.h"

using namespace OHOS::HiviewDFX;
using namespace testing::ext;
using namespace std;

namespace OHOS {
namespace HiviewDFX {
class DumpInfoHeaderTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    void SetUp() override;
    static int WriteLogFunc(int32_t fd, const char *buf, size_t len);
    static std::string result;
};
} // namespace HiviewDFX
} // namespace OHOS

std::string DumpInfoHeaderTest::result = "";

void DumpInfoHeaderTest::SetUpTestCase(void)
{
    result = "";
}

void DumpInfoHeaderTest::SetUp(void)
{
    result = "";
    DfxBufferWriter::GetInstance().SetWriteFunc(DumpInfoHeaderTest::WriteLogFunc);
}

int DumpInfoHeaderTest::WriteLogFunc(int32_t fd, const char *buf, size_t len)
{
    DumpInfoHeaderTest::result.append(std::string(buf, len));
    return 0;
}
namespace {
/**
 * @tc.name: DumpInfoHeaderTest001
 * @tc.desc: test print cpp crash dump info header
 * @tc.type: FUNC
 */
HWTEST_F(DumpInfoHeaderTest, DumpInfoHeaderTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest001: start.";
    std::string msg = "test string type crashObject.";
    pid_t pid = fork();
    if (pid < 0) {
        GTEST_LOG_(ERROR) << "Failed to fork new test process.";
    } else if (pid == 0) {
        sleep(2); // 2 : sleep 2 seconds
        exit(0);
    }
    pid_t tid = pid;
    pid_t nsPid = pid;
    uint64_t logFileCutoffSize = 1024;
    ProcessDumpRequest request = {
        .type = ProcessDumpType::DUMP_TYPE_CPP_CRASH,
        .tid = tid, .pid = pid, .nsPid = pid,
        .timeStamp = GetTimeMilliSeconds(),
        .crashLogConfig = (logFileCutoffSize << 32) + 0x3, // 32 : high 32 bit save cutoff size
    };
#ifdef __aarch_64__
    const int moveBit = 56;
    uint8_t type = 1;
    request.crashObj = (static_cast<uintptr_t>(type) << moveBit) |
        (reinterpret_cast<uintptr_t>(msg.c_str()) & 0x00ffffffffffffff);
#endif
    siginfo_t siginfo = { .si_signo = SIGABRT, .si_code = SI_TKILL };
    request.siginfo = siginfo;
    GetThreadNameByTid(request.tid, request.threadName, sizeof(request.threadName));
    GetProcessName(request.processName, sizeof(request.processName));
    DfxProcess process;
    process.InitProcessInfo(pid, nsPid, getuid(), request.processName);
    Unwinder unwinder(pid, nsPid, request.type == ProcessDumpType::DUMP_TYPE_CPP_CRASH);
    DumpInfoHeader dumpInfoHeader;
    dumpInfoHeader.Collect(process, request, unwinder);
    dumpInfoHeader.Print(process, request, unwinder);
    const std::vector<std::string> keyWords = {
        "Build info:", "Enabled app log configs:", "Extend pc lr printing:true",
        "Log cut off size:1024B", "Simplify maps printing:true", "Pid:", "Uid:",
        "Process name", "Timestamp:", "Process life time:", "Process Memory(kB):", "Reason:Signal:SIGABRT(SI_TKILL)",
#ifdef __aarch_64__
        "LastFatalMessage:" + msg,
#endif
    };
    process.Detach();
    for (const std::string& keyWord : keyWords) {
        ASSERT_TRUE(CheckContent(result, keyWord, true));
    }
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest001: end.";
}

/**
 * @tc.name: DumpInfoHeaderTest002
 * @tc.desc: test print dump catch dump info header
 * @tc.type: FUNC
 */
HWTEST_F(DumpInfoHeaderTest, DumpInfoHeaderTest002, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest002: start.";
    std::string msg = "test string type crashObject.";
    pid_t pid = fork();
    if (pid < 0) {
        GTEST_LOG_(ERROR) << "Failed to fork new test process.";
    } else if (pid == 0) {
        sleep(2); // 2 : sleep 2 seconds
        exit(0);
    }
    pid_t tid = pid;
    pid_t nsPid = pid;
    ProcessDumpRequest request = {
        .type = ProcessDumpType::DUMP_TYPE_DUMP_CATCH,
        .tid = tid,
        .pid = pid,
        .nsPid = pid,
        .timeStamp = GetTimeMilliSeconds(),
    };
    GetProcessName(request.processName, sizeof(request.processName));
    DfxProcess process;
    process.InitProcessInfo(pid, nsPid, getuid(), request.processName);
    Unwinder unwinder(pid, nsPid, request.type == ProcessDumpType::DUMP_TYPE_CPP_CRASH);
    DumpInfoHeader dumpInfoHeader;
    dumpInfoHeader.Collect(process, request, unwinder);
    dumpInfoHeader.Print(process, request, unwinder);
    const std::vector<std::string> keyWords = {
        "Timestamp:",
        "Pid:",
        "Uid:",
        "Process name",
    };
    process.Detach();
    for (const std::string& keyWord : keyWords) {
        ASSERT_TRUE(CheckContent(result, keyWord, true));
    }
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest002: end.";
}

#ifndef is_ohos_lite
HWTEST_F(DumpInfoHeaderTest, DumpInfoHeaderTest003_FfrtCoroutineStackOverflow, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest003_FfrtCoroutineStackOverflow: start.";
    pid_t pid = getpid();
    uintptr_t stackBegin = 0x100000;
    size_t stackSize = 0x8000;
    uintptr_t faultAddr = stackBegin - 0x100;

    ProcessDumpRequest request = {};
    request.type = ProcessDumpType::DUMP_TYPE_CPP_CRASH;
    request.tid = pid;
    request.pid = pid;
    request.nsPid = pid;
    request.timeStamp = GetTimeMilliSeconds();
    request.ffrtStackBegin = stackBegin;
    request.ffrtStackSize = stackSize;
    siginfo_t siginfo = {};
    siginfo.si_signo = SIGSEGV;
    siginfo.si_code = SEGV_MAPERR;
    siginfo.si_addr = reinterpret_cast<void*>(faultAddr);
    request.siginfo = siginfo;

    DfxProcess process;
    process.InitProcessInfo(pid, pid, getuid(), "test_process");
    process.keyThread_ = DfxThread::Create(pid, pid, pid, false);
    auto regs = DfxRegs::Create();
    ASSERT_NE(regs, nullptr);
    regs->SetSp(stackBegin - 0x200); // sp fell below the coroutine stack low boundary
    process.GetKeyThread()->SetThreadRegs(regs);

    Unwinder unwinder(pid, pid, false);
    DumpInfoHeader dumpInfoHeader;
    dumpInfoHeader.Collect(process, request, unwinder);
    dumpInfoHeader.Print(process, request, unwinder);
    ASSERT_TRUE(CheckContent(result, "coroutine stack-buffer-overflow", true));
    ASSERT_TRUE(CheckContent(result, "current thread stack low address = ", true));
    process.Detach();
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest003_FfrtCoroutineStackOverflow: end.";
}

HWTEST_F(DumpInfoHeaderTest, DumpInfoHeaderTest004_NonFfrtThreadNoFalsePositive, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest004_NonFfrtThreadNoFalsePositive: start.";
    pid_t pid = getpid();

    ProcessDumpRequest request = {};
    request.type = ProcessDumpType::DUMP_TYPE_CPP_CRASH;
    request.tid = pid;
    request.pid = pid;
    request.nsPid = pid;
    request.timeStamp = GetTimeMilliSeconds();
    request.ffrtStackBegin = 0;
    request.ffrtStackSize = 0;
    siginfo_t siginfo = {};
    siginfo.si_signo = SIGSEGV;
    siginfo.si_code = SEGV_MAPERR;
    siginfo.si_addr = reinterpret_cast<void*>(0x100000);
    request.siginfo = siginfo;

    DfxProcess process;
    process.InitProcessInfo(pid, pid, getuid(), "test_process");
    process.keyThread_ = DfxThread::Create(pid, pid, pid, false);

    Unwinder unwinder(pid, pid, false);
    DumpInfoHeader dumpInfoHeader;
    dumpInfoHeader.Collect(process, request, unwinder);
    dumpInfoHeader.Print(process, request, unwinder);
    ASSERT_TRUE(CheckContent(result, "coroutine stack-buffer-overflow", false));
    process.Detach();
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest004_NonFfrtThreadNoFalsePositive: end.";
}

HWTEST_F(DumpInfoHeaderTest, DumpInfoHeaderTest005_FfrtAddrAboveStackBegin, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest005_FfrtAddrAboveStackBegin: start.";
    pid_t pid = getpid();
    uintptr_t stackBegin = 0x100000;
    size_t stackSize = 0x8000;
    uintptr_t faultAddr = stackBegin + 0x100;

    ProcessDumpRequest request = {};
    request.type = ProcessDumpType::DUMP_TYPE_CPP_CRASH;
    request.tid = pid;
    request.pid = pid;
    request.nsPid = pid;
    request.timeStamp = GetTimeMilliSeconds();
    request.ffrtStackBegin = stackBegin;
    request.ffrtStackSize = stackSize;
    siginfo_t siginfo = {};
    siginfo.si_signo = SIGSEGV;
    siginfo.si_code = SEGV_MAPERR;
    siginfo.si_addr = reinterpret_cast<void*>(faultAddr);
    request.siginfo = siginfo;

    DfxProcess process;
    process.InitProcessInfo(pid, pid, getuid(), "test_process");
    process.keyThread_ = DfxThread::Create(pid, pid, pid, false);

    Unwinder unwinder(pid, pid, false);
    DumpInfoHeader dumpInfoHeader;
    dumpInfoHeader.Collect(process, request, unwinder);
    dumpInfoHeader.Print(process, request, unwinder);
    ASSERT_TRUE(CheckContent(result, "coroutine stack-buffer-overflow", false));
    process.Detach();
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest005_FfrtAddrAboveStackBegin: end.";
}

/**
 * @tc.name: DumpInfoHeaderTest006_FfrtSpValidNoFalsePositive
 * @tc.desc: ffrt thread with fault addr below stack begin but sp still in range should not be misjudged as overflow
 * @tc.type: FUNC
 */
HWTEST_F(DumpInfoHeaderTest, DumpInfoHeaderTest006_FfrtSpValidNoFalsePositive, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest006_FfrtSpValidNoFalsePositive: start.";
    pid_t pid = getpid();
    uintptr_t stackBegin = 0x100000;
    size_t stackSize = 0x8000;
    uintptr_t faultAddr = stackBegin - 0x100; // fault addr below coroutine stack begin

    ProcessDumpRequest request = {};
    request.type = ProcessDumpType::DUMP_TYPE_CPP_CRASH;
    request.tid = pid;
    request.pid = pid;
    request.nsPid = pid;
    request.timeStamp = GetTimeMilliSeconds();
    request.ffrtStackBegin = stackBegin;
    request.ffrtStackSize = stackSize;
    siginfo_t siginfo = {};
    siginfo.si_signo = SIGSEGV;
    siginfo.si_code = SEGV_MAPERR;
    siginfo.si_addr = reinterpret_cast<void*>(faultAddr);
    request.siginfo = siginfo;

    DfxProcess process;
    process.InitProcessInfo(pid, pid, getuid(), "test_process");
    process.keyThread_ = DfxThread::Create(pid, pid, pid, false);
    auto regs = DfxRegs::Create();
    ASSERT_NE(regs, nullptr);
    regs->SetSp(stackBegin + 0x100); // sp still within coroutine stack range, not overflowed
    process.GetKeyThread()->SetThreadRegs(regs);

    Unwinder unwinder(pid, pid, false);
    DumpInfoHeader dumpInfoHeader;
    dumpInfoHeader.Collect(process, request, unwinder);
    dumpInfoHeader.Print(process, request, unwinder);
    ASSERT_TRUE(CheckContent(result, "coroutine stack-buffer-overflow", false));
    process.Detach();
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest006_FfrtSpValidNoFalsePositive: end.";
}

/**
 * @tc.name: DumpInfoHeaderTest007_FfrtUnknownSpNoFalsePositive
 * @tc.desc: ffrt thread with fault addr below stack begin but sp unknown (0) should not be misjudged as overflow
 * @tc.type: FUNC
 */
HWTEST_F(DumpInfoHeaderTest, DumpInfoHeaderTest007_FfrtUnknownSpNoFalsePositive, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest007_FfrtUnknownSpNoFalsePositive: start.";
    pid_t pid = getpid();
    uintptr_t stackBegin = 0x100000;
    size_t stackSize = 0x8000;
    uintptr_t faultAddr = stackBegin - 0x100; // fault addr below coroutine stack begin

    ProcessDumpRequest request = {};
    request.type = ProcessDumpType::DUMP_TYPE_CPP_CRASH;
    request.tid = pid;
    request.pid = pid;
    request.nsPid = pid;
    request.timeStamp = GetTimeMilliSeconds();
    request.ffrtStackBegin = stackBegin;
    request.ffrtStackSize = stackSize;
    siginfo_t siginfo = {};
    siginfo.si_signo = SIGSEGV;
    siginfo.si_code = SEGV_MAPERR;
    siginfo.si_addr = reinterpret_cast<void*>(faultAddr);
    request.siginfo = siginfo;

    DfxProcess process;
    process.InitProcessInfo(pid, pid, getuid(), "test_process");
    // keyThread regs not set: GetThreadRegs() returns nullptr, sp falls back to 0 (unknown)
    process.keyThread_ = DfxThread::Create(pid, pid, pid, false);

    Unwinder unwinder(pid, pid, false);
    DumpInfoHeader dumpInfoHeader;
    dumpInfoHeader.Collect(process, request, unwinder);
    dumpInfoHeader.Print(process, request, unwinder);
    ASSERT_TRUE(CheckContent(result, "coroutine stack-buffer-overflow", false));
    process.Detach();
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest007_FfrtUnknownSpNoFalsePositive: end.";
}
#endif

/**
 * @tc.name: DumpInfoHeaderTest008_FileDeleteInodeId
 * @tc.desc: file delete dump header prints DEBUG SIGNAL(FILE_DELETE) reason with inode_id
 * @tc.type: FUNC
 */
HWTEST_F(DumpInfoHeaderTest, DumpInfoHeaderTest008_FileDeleteInodeId, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest008_FileDeleteInodeId: start.";
    constexpr int32_t testInodeId = 4321; // 4321 : test inode id
    pid_t pid = getpid();
    ProcessDumpRequest request = {};
    request.type = ProcessDumpType::DUMP_TYPE_FILE_DELETE;
    request.tid = pid;
    request.pid = pid;
    request.nsPid = pid;
    request.timeStamp = GetTimeMilliSeconds();
    siginfo_t siginfo = {};
    siginfo.si_signo = SIGLEAK_STACK;
    siginfo.si_code = -SIGLEAK_STACK_FILE_DELETE;
    siginfo.si_value.sival_int = testInodeId;
    request.siginfo = siginfo;

    DfxProcess process;
    process.InitProcessInfo(pid, pid, getuid(), "test_process");
    Unwinder unwinder(pid, pid, false);
    DumpInfoHeader dumpInfoHeader;
    dumpInfoHeader.Collect(process, request, unwinder);
    dumpInfoHeader.Print(process, request, unwinder);
    ASSERT_TRUE(CheckContent(result, "Reason:Signal:DEBUG SIGNAL(FILE_DELETE)", true));
    ASSERT_TRUE(CheckContent(result, "inode_id:4321", true));
    process.Detach();
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest008_FileDeleteInodeId: end.";
}

/**
 * @tc.name: DumpInfoHeaderTest009_StackOverflowBelowStackMap
 * @tc.desc: fault addr within one page below the [stack] map low boundary appends
 *           stack-buffer-overflow hint (pdump scenario: ffrt fields are zero)
 * @tc.type: FUNC
 */
HWTEST_F(DumpInfoHeaderTest, DumpInfoHeaderTest009_StackOverflowBelowStackMap, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest009_StackOverflowBelowStackMap: start.";
    pid_t pid = getpid();
    DfxProcess process;
    process.InitProcessInfo(pid, pid, getuid(), "test_process");
    process.keyThread_ = DfxThread::Create(pid, pid, pid, false);
    // crash mode parses all maps, so the non-exec [stack] map is available
    Unwinder unwinder(pid, pid, true);
    auto maps = unwinder.GetMaps();
    ASSERT_NE(maps, nullptr);
    std::vector<std::shared_ptr<DfxMap>> stackMaps;
    ASSERT_TRUE(maps->FindMapsByName("[stack]", stackMaps));
    ASSERT_NE(stackMaps[0], nullptr);
    // 4 bytes below the [stack] low boundary, within one page
    uint64_t faultAddr = stackMaps[0]->begin - sizeof(uint32_t);

    std::string reason = "Signal:SIGSEGV(SEGV_ACCERR)";
    DumpUtils::AppendStackOverflowHint(reason, faultAddr, process, *maps);
    ASSERT_TRUE(reason.find("current thread stack low address = ") != std::string::npos);
    ASSERT_TRUE(reason.find("probably caused by stack-buffer-overflow") != std::string::npos);
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest009_StackOverflowBelowStackMap: end.";
}

/**
 * @tc.name: DumpInfoHeaderTest010_NullDerefLowAddr
 * @tc.desc: fault addr below PAGE_SIZE appends null pointer hint, no
 *           stack-buffer-overflow hint is appended for the same addr, and a
 *           PAGE_SIZE-or-above addr appends nothing
 * @tc.type: FUNC
 */
HWTEST_F(DumpInfoHeaderTest, DumpInfoHeaderTest010_NullDerefLowAddr, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest010_NullDerefLowAddr: start.";
    pid_t pid = getpid();
    DfxProcess process;
    process.InitProcessInfo(pid, pid, getuid(), "test_process");
    process.keyThread_ = DfxThread::Create(pid, pid, pid, false);
    // crash mode parses all maps, so the non-exec [stack] map is available
    Unwinder unwinder(pid, pid, true);
    auto maps = unwinder.GetMaps();
    ASSERT_NE(maps, nullptr);
    constexpr uintptr_t nullPointerLikeAddr = 0x8; // 0x8: below PAGE_SIZE
    std::string reason = "Signal:SIGSEGV(SEGV_MAPERR)";
    ASSERT_TRUE(DumpUtils::AppendNullDerefHint(reason, nullPointerLikeAddr));
    ASSERT_TRUE(reason.find("probably caused by NULL pointer dereference") != std::string::npos);
    DumpUtils::AppendStackOverflowHint(reason, nullPointerLikeAddr, process, *maps);
    ASSERT_TRUE(reason.find("stack-buffer-overflow") == std::string::npos);
    constexpr uint64_t highFaultAddr = 0x10000; // 0x10000: 64KB, above PAGE_SIZE
    std::string highAddrReason = "Signal:SIGSEGV(SEGV_ACCERR)";
    ASSERT_FALSE(DumpUtils::AppendNullDerefHint(highAddrReason, highFaultAddr));
    ASSERT_EQ(highAddrReason, "Signal:SIGSEGV(SEGV_ACCERR)");
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest010_NullDerefLowAddr: end.";
}

/**
 * @tc.name: DumpInfoHeaderTest011_FarBelowStackNoHint
 * @tc.desc: fault addr far below the [stack] map low boundary (more than one page) appends
 *           no hint, avoiding false positive
 * @tc.type: FUNC
 */
HWTEST_F(DumpInfoHeaderTest, DumpInfoHeaderTest011_FarBelowStackNoHint, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest011_FarBelowStackNoHint: start.";
    pid_t pid = getpid();
    DfxProcess process;
    process.InitProcessInfo(pid, pid, getuid(), "test_process");
    process.keyThread_ = DfxThread::Create(pid, pid, pid, false);
    // crash mode parses all maps, so the non-exec [stack] map is available
    Unwinder unwinder(pid, pid, true);
    auto maps = unwinder.GetMaps();
    ASSERT_NE(maps, nullptr);
    std::vector<std::shared_ptr<DfxMap>> stackMaps;
    ASSERT_TRUE(maps->FindMapsByName("[stack]", stackMaps));
    ASSERT_NE(stackMaps[0], nullptr);
    constexpr uintptr_t farBelowOffset = 0x10000; // 0x10000: 64KB, far more than one page
    uint64_t faultAddr = stackMaps[0]->begin - farBelowOffset;

    std::string reason = "Signal:SIGSEGV(SEGV_ACCERR)";
    DumpUtils::AppendStackOverflowHint(reason, faultAddr, process, *maps);
    ASSERT_EQ(reason, "Signal:SIGSEGV(SEGV_ACCERR)");
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest011_FarBelowStackNoHint: end.";
}

/**
 * @tc.name: DumpInfoHeaderTest012_NullKeyThreadNoHint
 * @tc.desc: null key thread appends no hint and does not crash
 * @tc.type: FUNC
 */
HWTEST_F(DumpInfoHeaderTest, DumpInfoHeaderTest012_NullKeyThreadNoHint, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest012_NullKeyThreadNoHint: start.";
    pid_t pid = getpid();
    DfxProcess process;
    process.InitProcessInfo(pid, pid, getuid(), "test_process");
    // keyThread is intentionally not set
    Unwinder unwinder(pid, pid, true);
    auto maps = unwinder.GetMaps();
    ASSERT_NE(maps, nullptr);
    constexpr uintptr_t faultAddr = 0x10000; // 0x10000: 64KB, any valid fault addr
    std::string reason = "Signal:SIGSEGV(SEGV_ACCERR)";
    DumpUtils::AppendStackOverflowHint(reason, faultAddr, process, *maps);
    ASSERT_EQ(reason, "Signal:SIGSEGV(SEGV_ACCERR)");
    GTEST_LOG_(INFO) << "DumpInfoHeaderTest012_NullKeyThreadNoHint: end.";
}
}