/*
 * Copyright (c) 2021-2025 Huawei Device Co., Ltd.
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
#include <climits>
#include <memory>
#include <string>

#include "dfx_elf_parser.h"
#include "dfx_ptrace.h"
#include "dfx_regs.h"
#include "dfx_regs_get.h"
#include "dfx_buffer_writer.h"
#include "dfx_dump_request.h"
#include "dfx_thread.h"
#include "dump_utils.h"
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include "process_dumper.h"
#include "dfx_util.h"
#include "dfx_test_util.h"
#include "dfx_socket_request.h"
#include "proc_util.h"
#include "lite_process_dumper.h"
#include "minidump_dumper_test_helper.h"

using namespace OHOS::HiviewDFX;
using namespace testing::ext;
using namespace std;

namespace OHOS {
namespace HiviewDFX {
int g_pipeFd[] = {-1, -1};
class ProcessDumpTest : public testing::Test {
public:
    void SetUp() override
    {
        pipe2(g_pipeFd, O_NONBLOCK);
        int newSize = 1024 * 1024; // 1MB
        fcntl(g_pipeFd[PIPE_WRITE], F_SETPIPE_SZ, newSize);
    }
    void TearDown() override
    {
        ClosePipeFd(g_pipeFd[PIPE_WRITE]);
        ClosePipeFd(g_pipeFd[PIPE_READ]);
    }
};
} // namespace HiviewDFX
} // namespace OHOS

namespace {
void *SleepThread(void *argv)
{
    int threadID = *(int*)argv;
    printf("create MultiThread %d", threadID);

    const int sleepTime = 10;
    sleep(sleepTime);

    return nullptr;
}

/**
 * @tc.name: DfxProcessTest003
 * @tc.desc: test init other threads
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, DfxProcessTest003, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "DfxProcessTest003: start.";
    DfxProcess process;
    process.InitProcessInfo(getpid(), getpid(), getuid(), "");
    pthread_t childThread;
    int threadID[1] = {1};
    pthread_create(&childThread, nullptr, SleepThread, &threadID[0]);
    pthread_detach(childThread);
    ProcessDumpRequest request = {
        .type = ProcessDumpType::DUMP_TYPE_DUMP_CATCH,
        .tid = gettid(),
        .pid = getpid(),
        .nsPid = getpid(),
    };
    auto ret = process.InitOtherThreads(request);
    EXPECT_EQ(DumpErrorCode::DUMP_ESUCCESS, ret) << "DfxProcessTest003 Failed";
    auto threads = process.GetOtherThreads();
    EXPECT_GT(threads.size(), 0) << "DfxProcessTest003 Failed";
    process.ClearOtherThreads();
    threads = process.GetOtherThreads();
    EXPECT_EQ(threads.size(), 0) << "DfxProcessTest003 Failed";
    GTEST_LOG_(INFO) << "DfxProcessTest003: end.";
}

/**
 * @tc.name: DfxProcessTest004
 * @tc.desc: test Attach Detach
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, DfxProcessTest004, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxProcessTest004: start.";
    DfxProcess process;
    process.InitProcessInfo(getpid(), getpid(), getuid(), "");
    ProcessDumpRequest request = {
        .type = ProcessDumpType::DUMP_TYPE_DUMP_CATCH,
        .tid = gettid(),
        .pid = getpid(),
        .nsPid = getpid(),
    };
    auto ret = process.InitOtherThreads(request);
    EXPECT_EQ(DumpErrorCode::DUMP_ESUCCESS, ret) << "DfxProcessTest004 Failed";
    process.Attach();
    process.Detach();
    GTEST_LOG_(INFO) << "DfxProcessTest004: end.";
}

/**
 * @tc.name: DfxProcessTest005
 * @tc.desc: test DfxProcess ChangeTid
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, DfxProcessTest005, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxProcessTest005: start.";
    pid_t pid = getpid();
    DfxProcess process1;
    process1.InitProcessInfo(pid, pid, getuid(), "");
    pid_t ret = process1.ChangeTid(pid, false);
    process1.Attach();
    process1.Detach();
    ASSERT_EQ(ret, pid);
    pthread_t tid;
    int threadID[1] = {1};
    pthread_create(&tid, nullptr, SleepThread, &threadID[0]);
    pthread_detach(tid);
    DfxProcess process2;
    process2.InitProcessInfo(pid, pid, getuid(), "");
    ret = process2.ChangeTid(pid, false);
    process2.Attach();
    process2.Detach();
    ASSERT_EQ(ret, pid);
    GTEST_LOG_(INFO) << "DfxProcessTest005: end.";
}

/**
 * @tc.name: DfxProcessTest006
 * @tc.desc: test DfxProcess ChangeTid
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, DfxProcessTest006, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxProcessTest006: start.";
    pid_t pid = getpid();
    DfxProcess process;
    process.InitProcessInfo(pid, pid, getuid(), "");
    pid_t id = process.ChangeTid(pid, false);
    process.GetKeyThread() = DfxThread::Create(pid, pid, pid);
    process.Attach(true);
    DfxPtrace::Detach(pid);
    ASSERT_TRUE(id != 0);
    GTEST_LOG_(INFO) << "DfxProcessTest006: end.";
}

/**
 * @tc.name: DfxProcessTest007
 * @tc.desc: test DfxProcess ChangeTid
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, DfxProcessTest007, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxProcessTest007: start.";
    pid_t curPid = getpid();
    pid_t pid = fork();
    if (pid == 0) {
        sleep(1);
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, WNOHANG);
    DfxProcess process;
    process.InitProcessInfo(curPid, pid, getuid(), "");
    pid_t id = process.ChangeTid(pid, false);
    ProcessDumpRequest request = {
        .type = ProcessDumpType::DUMP_TYPE_DUMP_CATCH,
        .tid = pid,
        .pid = pid,
        .nsPid = curPid,
    };
    process.InitKeyThread(request);
    id = process.ChangeTid(pid, false);
    ASSERT_NE(id, 0);
    GTEST_LOG_(INFO) << "DfxProcessTest007: end.";
}

/**
 * @tc.name: DfxThreadTest002
 * @tc.desc: test DfxThread GetThreadRegs
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, DfxThreadTest002, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxThreadTest002: start.";
    int32_t pid = 243, tid = 243;
    DfxThread thread(pid, tid, tid);
    std::shared_ptr<DfxRegs> inputrefs;
    thread.SetThreadRegs(inputrefs);
    std::shared_ptr<DfxRegs> outputrefs = thread.GetThreadRegs();
    EXPECT_EQ(true, inputrefs == outputrefs) << "DfxThreadTest002 Failed";
    GTEST_LOG_(INFO) << "DfxThreadTest002: end.";
}

/**
 * @tc.name: DfxThreadTest003
 * @tc.desc: test DfxThread GetProcessInfo
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, DfxThreadTest003, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxThreadTest003: start.";
    const int32_t tid = 99999;
    DfxThread thread(tid, tid, tid, true);
    EXPECT_EQ(true, thread.GetProcessInfo() == nullptr) << "DfxThreadTest003 Failed";
    DumpUtils::IsSelinuxPermissive();
    GTEST_LOG_(INFO) << "DfxThreadTest003: end.";
}

#if defined(__aarch64__)
/**
 * @tc.name: LiteProcessDumpTest001
 * @tc.desc: test DfxThread GetThreadRegs
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest001: start.";
    LiteProcessDumper liteDumper;
    EXPECT_FALSE(liteDumper.Dump(666666));
    GTEST_LOG_(INFO) << "LiteProcessDumpTest001: end.";
}

/**
 * @tc.name: LiteProcessDumpTest002
 * @tc.desc: test ReadRequest
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest002, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest002: start.";
    LiteProcessDumper liteDumper;
    ProcessDumpRequest request;
    request.pid = 9999;
    write(g_pipeFd[PIPE_WRITE], &request, sizeof(request));
    liteDumper.ReadRequest(g_pipeFd[PIPE_READ]);
    EXPECT_EQ(liteDumper.request_.pid, 9999);
    GTEST_LOG_(INFO) << "LiteProcessDumpTest002: end.";
}

/**
 * @tc.name: LiteProcessDumpTest003
 * @tc.desc: test LiteDump ReadStat
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest003, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest003: start.";
    LiteProcessDumper liteDumper;
    char stat[PROC_STAT_BUF_SIZE] = "3197 (ohos.sceneboard) S 631 1 1 0 0 0 287275 287275 286258 286258 30159 0 0 0"
                        " -14 -10 30 0 "
                        "1278 39994892288 147148 0 0 0 545876298272 0 0 0 0 0 0 0 9 0 0 1 13 1 0 0 0 368254310288 "
                        "368254317648 383078469632 545876298954 545876299229 545876299229 545876299728 0 0";
    EXPECT_TRUE(g_pipeFd[PIPE_WRITE] > 0 && g_pipeFd[PIPE_READ] > 0);
    EXPECT_EQ(write(g_pipeFd[PIPE_WRITE], stat, sizeof(stat)), sizeof(stat));
    liteDumper.ReadStat(g_pipeFd[PIPE_READ]);
    EXPECT_EQ(liteDumper.stat_, std::string(stat));
    GTEST_LOG_(INFO) << "LiteProcessDumpTest003: end.";
}

/**
 * @tc.name: LiteProcessDumpTest004
 * @tc.desc: test LiteDump ReadStatm
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest004, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest004: start.";
    LiteProcessDumper liteDumper;
    char statm[PROC_STATM_BUF_SIZE] = "9765969 146791 69282 17 0 141771 0";
    write(g_pipeFd[PIPE_WRITE], statm, sizeof(statm));
    liteDumper.ReadStatm(g_pipeFd[PIPE_READ]);
    EXPECT_EQ(liteDumper.statm_, std::string(statm));
    GTEST_LOG_(INFO) << "LiteProcessDumpTest004: end.";
}

/**
 * @tc.name: LiteProcessDumpTest005
 * @tc.desc: test liteDump ReadStack
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest005, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest005: start.";
    LiteProcessDumper liteDumper;
    std::string str = "test stack buf";
    write(g_pipeFd[PIPE_WRITE], str.c_str(), str.length() + 1);
    liteDumper.ReadStack(g_pipeFd[PIPE_READ]);
    std::string s(liteDumper.stackBuf_.begin(), liteDumper.stackBuf_.end());
    EXPECT_EQ(s.substr(0, str.length()), str);

    std::string sk(PRIV_COPY_STACK_BUFFER_SIZE, 'a');
    write(g_pipeFd[PIPE_WRITE], sk.c_str(), sk.length());
    liteDumper.ReadStack(g_pipeFd[PIPE_READ]);

    GTEST_LOG_(INFO) << "LiteProcessDumpTest005: end.";
}

/**
 * @tc.name: LiteProcessDumpTest006
 * @tc.desc: test LiteDump ReadMemory
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest006, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest006: start.";
    LiteProcessDumper liteDumper;
    constexpr int totalSize = 32 * 31 * 8 + 64 * 2 * 8;
    char tmpStr[totalSize] = "start trans register";
    write(g_pipeFd[PIPE_WRITE], tmpStr, 50);
    EXPECT_EQ(write(g_pipeFd[PIPE_WRITE], tmpStr, totalSize), totalSize);
    write(g_pipeFd[PIPE_WRITE], tmpStr, 50);
    ClosePipeFd(g_pipeFd[PIPE_WRITE]);
    ProcessDumpRequest request {};
    liteDumper.ReadMemoryNearRegister(g_pipeFd[PIPE_READ], request);
    auto& ins = MemoryNearRegisterUtil::GetInstance();
    auto info = ins.blocksInfo_.front().content;

    std::string s(info.begin(), info.end());
    GTEST_LOG_(INFO) << "LiteProcessDumpTest006: info" << s;

    liteDumper.Unwind();
    liteDumper.InitProcess();
    liteDumper.PrintAll();
    GTEST_LOG_(INFO) << "LiteProcessDumpTest006: end.";
}

/**
 * @tc.name: LiteProcessDumpTest009
 * @tc.desc: test DfxBufferWriter GetFaultloggerdRequestType
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest009, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest009: start.";
    auto& writer = DfxBufferWriter::GetInstance();
    writer.request_ = {};
    writer.request_.siginfo.si_signo = SIGLEAK_STACK;
    writer.request_.siginfo.si_code = -SIGLEAK_STACK_FDSAN;
    EXPECT_EQ(writer.GetFaultloggerdRequestType(), FaultLoggerType::CPP_STACKTRACE);
    writer.request_.siginfo.si_code = -SIGLEAK_STACK_JEMALLOC;
    EXPECT_EQ(writer.GetFaultloggerdRequestType(), FaultLoggerType::CPP_STACKTRACE);
    writer.request_.siginfo.si_code = -SIGLEAK_STACK_BADFD;
    EXPECT_EQ(writer.GetFaultloggerdRequestType(), FaultLoggerType::CPP_STACKTRACE);
    writer.request_.siginfo.si_code = -SIGLEAK_STACK_FILE_DELETE;
    EXPECT_EQ(writer.GetFaultloggerdRequestType(), FaultLoggerType::FILE_DELETE_STACKTRACE);
    writer.request_.siginfo.si_code = -99;
    EXPECT_EQ(writer.GetFaultloggerdRequestType(), FaultLoggerType::LEAK_STACKTRACE);

    writer.request_.siginfo.si_signo = SIGDUMP;
    EXPECT_EQ(writer.GetFaultloggerdRequestType(), FaultLoggerType::CPP_STACKTRACE);
    writer.request_.siginfo.si_signo = SIGILL;
    EXPECT_EQ(writer.GetFaultloggerdRequestType(), FaultLoggerType::CPP_CRASH);
    GTEST_LOG_(INFO) << "LiteProcessDumpTest009: end.";
}

/**
 * @tc.name: LiteProcessDumpTest010
 * @tc.desc: test CollectOpenFiles function
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest010, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest010: start.";
    LiteProcessDumper liteDumper;
    std::string testData = "OpenFiles:\n0->/dev/null FILE 123\n1->/dev/urandom FILE 456\nend trans openfiles\n";
    liteDumper.rawData_ = testData;
    liteDumper.CollectOpenFiles();
    EXPECT_FALSE(liteDumper.fdFiles_.empty());
    EXPECT_TRUE(liteDumper.rawData_.find("end trans openfiles") == std::string::npos);
    GTEST_LOG_(INFO) << "LiteProcessDumpTest010: end.";
}

/**
 * @tc.name: LiteProcessDumpTest011
 * @tc.desc: test MmapJitSymbol function
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest011, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest011: start.";
    LiteProcessDumper liteDumper;
    liteDumper.rawData_ = "test jit symbol data";
    liteDumper.MmapJitSymbol();
    EXPECT_NE(liteDumper.jitSymbolMMap_, MAP_FAILED);
    liteDumper.MunmapJitSymbol();
    EXPECT_EQ(liteDumper.jitSymbolMMap_, MAP_FAILED);
    GTEST_LOG_(INFO) << "LiteProcessDumpTest011: end.";
}

/**
 * @tc.name: LiteProcessDumpTest012
 * @tc.desc: test PrintOpenFiles function
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest012, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest012: start.";
    LiteProcessDumper liteDumper;
    liteDumper.fdFiles_[0] = "0->/dev/null FILE 123\n";
    liteDumper.fdFiles_[1] = "1->/dev/urandom FILE 456\n";
    liteDumper.PrintOpenFiles();
    GTEST_LOG_(INFO) << "LiteProcessDumpTest012: end.";
}

/**
 * @tc.name: LiteProcessDumpTest013
 * @tc.desc: test CollectOpenFiles with no end marker
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest013, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest013: start.";
    LiteProcessDumper liteDumper;
    std::string testData = "0->/dev/null FILE 123\n1->/dev/urandom FILE 456\n";
    liteDumper.rawData_ = testData;
    liteDumper.CollectOpenFiles();
    EXPECT_EQ(liteDumper.fdFiles_.size(), 2);
    GTEST_LOG_(INFO) << "LiteProcessDumpTest013: end.";
}
#endif

/**
 * @tc.name: LiteProcessDumpTest014
 * @tc.desc: test AnnotateReasonHints appends stack overflow or null pointer hint
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest014, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest014: start.";
    LiteProcessDumper liteDumper;
    liteDumper.request_.pid = getpid();
    liteDumper.process_ = std::make_shared<DfxProcess>();
    liteDumper.process_->InitProcessInfo(getpid(), getpid(), getuid(), "test_proc");
    liteDumper.process_->SetKeyThread(DfxThread::Create(getpid(), getpid(), getpid(), false));

    // [stack] map starts at 0x7000
    std::string mapsBuffer = "7000-9000 rw-p 00000000 00:00 0 [stack]\n";
    liteDumper.dfxMaps_ = DfxMaps::CreateByBuffer(std::string(), mapsBuffer);
    ASSERT_NE(liteDumper.dfxMaps_, nullptr);

    constexpr uintptr_t stackOverflowAddr = 0x6ff0; // 0x6ff0: 16 bytes below the [stack] low boundary
    siginfo_t siginfo = {};
    siginfo.si_signo = SIGSEGV;
    siginfo.si_code = SEGV_ACCERR;
    siginfo.si_addr = reinterpret_cast<void*>(stackOverflowAddr);
    liteDumper.request_.siginfo = siginfo;
    std::string stackReason = "Signal:SIGSEGV(SEGV_ACCERR)";
    liteDumper.AnnotateReasonHints(stackReason);
    EXPECT_TRUE(stackReason.find("current thread stack low address = ") != std::string::npos);
    EXPECT_TRUE(stackReason.find("probably caused by stack-buffer-overflow") != std::string::npos);

    constexpr uintptr_t nullDerefAddr = 0x8; // 0x8: below PAGE_SIZE
    siginfo.si_addr = reinterpret_cast<void*>(nullDerefAddr);
    liteDumper.request_.siginfo = siginfo;
    std::string nullReason = "Signal:SIGSEGV(SEGV_ACCERR)";
    liteDumper.AnnotateReasonHints(nullReason);
    EXPECT_TRUE(nullReason.find("probably caused by NULL pointer dereference") != std::string::npos);

    siginfo.si_signo = SIGABRT;
    siginfo.si_code = SI_TKILL;
    liteDumper.request_.siginfo = siginfo;
    std::string bareReason = "Signal:SIGABRT(SI_TKILL)";
    liteDumper.AnnotateReasonHints(bareReason);
    EXPECT_EQ(bareReason, "Signal:SIGABRT(SI_TKILL)");
    GTEST_LOG_(INFO) << "LiteProcessDumpTest014: end.";
}

/**
 * @tc.name: LiteProcessDumpTest015
 * @tc.desc: test AddFramesToNativeTable filters js frames and only adds native frames
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest015, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest015: start.";
    LiteProcessDumper liteDumper;
    liteDumper.process_ = std::make_shared<DfxProcess>();
    auto thread = DfxThread::Create(getpid(), 100, 100, false);
    ASSERT_NE(thread, nullptr);
    DfxFrame jsFrame = BuildNativeFrame(0x1111, nullptr, "jsFunc", 0);
    jsFrame.isJsFrame = true;
    std::vector<DfxFrame> frames = {jsFrame, BuildNativeFrame(0x2222, nullptr, "nativeFunc", 0x10)};
    thread->SetFrames(frames);
    liteDumper.AddFramesToNativeTable(thread->GetFrames());
    auto& framesTable = liteDumper.process_->GetNativeFramesTable();
    EXPECT_EQ(framesTable.size(), 1u);
    EXPECT_TRUE(framesTable.find(0x1111) == framesTable.end());
    auto iter = framesTable.find(0x2222);
    ASSERT_TRUE(iter != framesTable.end());
    EXPECT_EQ(iter->second.funcName, "nativeFunc");
    EXPECT_EQ(iter->second.funcOffset, 0x10u);
    liteDumper.AddFramesToNativeTable(std::vector<DfxFrame>());
    EXPECT_EQ(framesTable.size(), 1u);
    GTEST_LOG_(INFO) << "LiteProcessDumpTest015: end.";
}

/**
 * @tc.name: LiteProcessDumpTest016
 * @tc.desc: test SymbolizeFrames with null unwinder returns without symbolizing
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest016, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest016: start.";
    LiteProcessDumper liteDumper;
    liteDumper.process_ = std::make_shared<DfxProcess>();
    liteDumper.process_->AddNativeFramesTable(
        std::make_pair(0x1000, BuildNativeFrame(0x1000, nullptr, "originFunc", 0)));
    liteDumper.SymbolizeFrames(); // unwinder_ is nullptr
    auto& framesTable = liteDumper.process_->GetNativeFramesTable();
    auto iter = framesTable.find(0x1000);
    ASSERT_TRUE(iter != framesTable.end());
    EXPECT_FALSE(iter->second.parseSymbolState.IsParseSymbolComplete());
    EXPECT_EQ(iter->second.funcName, "originFunc");
    GTEST_LOG_(INFO) << "LiteProcessDumpTest016: end.";
}

/**
 * @tc.name: LiteProcessDumpTest017
 * @tc.desc: test SymbolizeFrames with null process returns without symbolizing
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest017, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest017: start.";
    LiteProcessDumper liteDumper;
    liteDumper.unwinder_ = std::make_shared<Unwinder>();
    liteDumper.SymbolizeFrames(); // process_ is nullptr
    liteDumper.AddFramesToNativeTable({BuildNativeFrame(0x1000, nullptr, "staleFunc", 0)}); // process_ is nullptr
    EXPECT_EQ(liteDumper.process_, nullptr);
    EXPECT_NE(liteDumper.unwinder_, nullptr);
    GTEST_LOG_(INFO) << "LiteProcessDumpTest017: end.";
}

/**
 * @tc.name: LiteProcessDumpTest018
 * @tc.desc: test SymbolizeFrames with empty frames table returns without filling symbols
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest018, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest018: start.";
    LiteProcessDumper liteDumper;
    liteDumper.process_ = std::make_shared<DfxProcess>();
    liteDumper.unwinder_ = std::make_shared<Unwinder>();
    auto keyThread = DfxThread::Create(getpid(), getpid(), getpid(), false);
    ASSERT_NE(keyThread, nullptr);
    keyThread->SetFrames({BuildNativeFrame(0x1000, nullptr, "staleFunc", 0x99)});
    liteDumper.process_->SetKeyThread(keyThread);
    liteDumper.SymbolizeFrames(); // frames table is empty
    EXPECT_TRUE(liteDumper.process_->GetNativeFramesTable().empty());
    ASSERT_EQ(keyThread->GetFrames().size(), 1u);
    EXPECT_EQ(keyThread->GetFrames().at(0).funcName, "staleFunc");
    EXPECT_EQ(keyThread->GetFrames().at(0).funcOffset, 0x99u);
    GTEST_LOG_(INFO) << "LiteProcessDumpTest018: end.";
}

/**
 * @tc.name: LiteProcessDumpTest019
 * @tc.desc: test SymbolizeFrames groups frames by map and releases elf after each group
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest019, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest019: start.";
    LiteProcessDumper liteDumper;
    liteDumper.process_ = std::make_shared<DfxProcess>();
    liteDumper.unwinder_ = std::make_shared<Unwinder>();
    auto mapA = BuildTestMapWithElf(0x1000, 0x2000, "/data/test/lite_symbol_a.so");
    auto mapB = std::make_shared<DfxMap>(0x5000, 0x6000, 0, "r-xp", "/data/test/lite_symbol_b.so");
    ASSERT_NE(mapA, nullptr);
    ASSERT_NE(mapB, nullptr);
    liteDumper.AddFramesToNativeTable({
        BuildNativeFrame(0x1100, mapA, "resolvedFuncA", 0x10),
        BuildNativeFrame(0x1200, mapA, "resolvedFuncA2", 0x20),
        BuildNativeFrame(0x5100, mapB, "resolvedFuncB", 0x30),
        BuildNativeFrame(0x5200, mapB, "resolvedFuncB2", 0x40),
        BuildNativeFrame(0x9999, nullptr, "resolvedNull", 0x98)
    });
    liteDumper.SymbolizeFrames();
    EXPECT_EQ(mapA->elf, nullptr); // released after mapA group is symbolized
    EXPECT_EQ(mapB->elf, nullptr); // GetElf failed for nonexistent file
    auto& framesTable = liteDumper.process_->GetNativeFramesTable();
    ASSERT_EQ(framesTable.size(), 5u);
    EXPECT_TRUE(framesTable.find(0x1100)->second.parseSymbolState.IsParseSymbolComplete());
    EXPECT_TRUE(framesTable.find(0x1200)->second.parseSymbolState.IsParseSymbolComplete());
    EXPECT_FALSE(framesTable.find(0x5100)->second.parseSymbolState.IsParseSymbolComplete());
    EXPECT_FALSE(framesTable.find(0x5200)->second.parseSymbolState.IsParseSymbolComplete());
    EXPECT_FALSE(framesTable.find(0x9999)->second.parseSymbolState.IsParseSymbolComplete());
    GTEST_LOG_(INFO) << "LiteProcessDumpTest019: end.";
}

/**
 * @tc.name: LiteProcessDumpTest020
 * @tc.desc: test SymbolizeFrames with single frame table symbolizes and releases elf
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest020, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest020: start.";
    LiteProcessDumper liteDumper;
    liteDumper.process_ = std::make_shared<DfxProcess>();
    liteDumper.unwinder_ = std::make_shared<Unwinder>();
    liteDumper.request_.type = ProcessDumpType::DUMP_TYPE_DUMP_CATCH; // deadline is zero
    auto mapA = BuildTestMapWithElf(0x1000, 0x2000, "/data/test/lite_symbol_single.so");
    ASSERT_NE(mapA, nullptr);
    auto keyThread = DfxThread::Create(getpid(), getpid(), getpid(), false);
    ASSERT_NE(keyThread, nullptr);
    std::vector<DfxFrame> frames = {BuildNativeFrame(0x1100, mapA, "resolvedSingle", 0x10)};
    liteDumper.AddFramesToNativeTable(frames);
    keyThread->SetFrames({BuildNativeFrame(0x1100, mapA, "staleSingle", 0x99)});
    liteDumper.process_->SetKeyThread(keyThread);
    liteDumper.SymbolizeFrames();
    EXPECT_EQ(mapA->elf, nullptr);
    ASSERT_EQ(keyThread->GetFrames().size(), 1u);
    EXPECT_EQ(keyThread->GetFrames().at(0).funcName, "resolvedSingle");
    EXPECT_EQ(keyThread->GetFrames().at(0).funcOffset, 0x10u);
    GTEST_LOG_(INFO) << "LiteProcessDumpTest020: end.";
}

/**
 * @tc.name: LiteProcessDumpTest021
 * @tc.desc: test FillThreadsSymbol skips null key thread and null thread element
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest021, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest021: start.";
    LiteProcessDumper liteDumper;
    liteDumper.process_ = std::make_shared<DfxProcess>();
    DfxFrame tableFrame = BuildNativeFrame(0x1000, nullptr, "resolvedDirect", 0x10);
    tableFrame.parseSymbolState.SetParseSymbolState(true);
    liteDumper.process_->AddNativeFramesTable(std::make_pair(0x1000, tableFrame));
    auto otherThread = DfxThread::Create(getpid(), 100, 100, false);
    ASSERT_NE(otherThread, nullptr);
    otherThread->SetFrames({BuildNativeFrame(0x1000, nullptr, "staleDirect", 0x99)});
    liteDumper.process_->GetOtherThreads().push_back(nullptr);
    liteDumper.process_->GetOtherThreads().push_back(otherThread);
    DumpUtils::FillThreadsSymbol(*liteDumper.process_); // key thread is nullptr
    EXPECT_EQ(liteDumper.process_->GetKeyThread(), nullptr);
    ASSERT_EQ(otherThread->GetFrames().size(), 1u);
    EXPECT_EQ(otherThread->GetFrames().at(0).funcName, "resolvedDirect");
    EXPECT_EQ(otherThread->GetFrames().at(0).funcOffset, 0x10u);
    GTEST_LOG_(INFO) << "LiteProcessDumpTest021: end.";
}

/**
 * @tc.name: LiteProcessDumpTest022
 * @tc.desc: test SymbolizeFrames fills symbols to key thread and other threads
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest022, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest022: start.";
    LiteProcessDumper liteDumper;
    liteDumper.process_ = std::make_shared<DfxProcess>();
    liteDumper.unwinder_ = std::make_shared<Unwinder>();
    auto mapA = BuildTestMapWithElf(0x1000, 0x2000, "/data/test/lite_symbol_fill.so");
    auto mapB = std::make_shared<DfxMap>(0x5000, 0x6000, 0, "r-xp", "/data/test/lite_symbol_fill_b.so");
    ASSERT_NE(mapA, nullptr);
    ASSERT_NE(mapB, nullptr);
    liteDumper.AddFramesToNativeTable({
        BuildNativeFrame(0x1100, mapA, "resolvedFuncA", 0x10),
        BuildNativeFrame(0x9999, nullptr, "resolvedNull", 0x98),
        BuildNativeFrame(0x5100, mapB, "resolvedFuncB", 0x30)
    });
    auto keyThread = DfxThread::Create(getpid(), getpid(), getpid(), false);
    auto otherThread = DfxThread::Create(getpid(), 100, 100, false);
    ASSERT_NE(keyThread, nullptr);
    ASSERT_NE(otherThread, nullptr);
    keyThread->SetFrames({
        BuildNativeFrame(0x1100, mapA, "staleKeyA", 0x99),
        BuildNativeFrame(0x9999, nullptr, "staleKeyN", 0x98)
    });
    otherThread->SetFrames({BuildNativeFrame(0x5100, mapB, "staleOtherB", 0x96)});
    liteDumper.process_->SetKeyThread(keyThread);
    liteDumper.process_->GetOtherThreads().push_back(otherThread);
    liteDumper.SymbolizeFrames();
    ASSERT_EQ(keyThread->GetFrames().size(), 2u);
    EXPECT_EQ(keyThread->GetFrames().at(0).funcName, "resolvedFuncA");
    EXPECT_EQ(keyThread->GetFrames().at(0).funcOffset, 0x10u);
    EXPECT_EQ(keyThread->GetFrames().at(1).funcName, "staleKeyN");
    EXPECT_EQ(keyThread->GetFrames().at(1).funcOffset, 0x98u);
    ASSERT_EQ(otherThread->GetFrames().size(), 1u);
    EXPECT_EQ(otherThread->GetFrames().at(0).funcName, "staleOtherB");
    EXPECT_EQ(otherThread->GetFrames().at(0).funcOffset, 0x96u);
    GTEST_LOG_(INFO) << "LiteProcessDumpTest022: end.";
}

/**
 * @tc.name: LiteProcessDumpTest023
 * @tc.desc: test SymbolizeFrames with dumpcatch type and far deadline waits for symbols
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest023, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest023: start.";
    constexpr uint64_t farDeadlineMs = 60000; // 60s : wait time larger than symbol parse time
    LiteProcessDumper liteDumper;
    liteDumper.process_ = std::make_shared<DfxProcess>();
    liteDumper.unwinder_ = std::make_shared<Unwinder>();
    liteDumper.request_.type = ProcessDumpType::DUMP_TYPE_DUMP_CATCH;
    liteDumper.expectedDumpFinishTime_ = GetAbsTimeMilliSeconds() + farDeadlineMs;
    auto mapA = BuildTestMapWithElf(0x1000, 0x2000, "/data/test/lite_symbol_deadline.so");
    ASSERT_NE(mapA, nullptr);
    auto keyThread = DfxThread::Create(getpid(), getpid(), getpid(), false);
    ASSERT_NE(keyThread, nullptr);
    std::vector<DfxFrame> frames = {BuildNativeFrame(0x1100, mapA, "resolvedDeadline", 0x10)};
    liteDumper.AddFramesToNativeTable(frames);
    keyThread->SetFrames({BuildNativeFrame(0x1100, mapA, "staleDeadline", 0x99)});
    liteDumper.process_->SetKeyThread(keyThread);
    liteDumper.SymbolizeFrames();
    EXPECT_EQ(mapA->elf, nullptr);
    ASSERT_EQ(keyThread->GetFrames().size(), 1u);
    EXPECT_EQ(keyThread->GetFrames().at(0).funcName, "resolvedDeadline");
    EXPECT_EQ(keyThread->GetFrames().at(0).funcOffset, 0x10u);
    GTEST_LOG_(INFO) << "LiteProcessDumpTest023: end.";
}

/**
 * @tc.name: LiteProcessDumpTest024
 * @tc.desc: test SymbolizeFrames with dumpcatch type and arrived deadline cancels waiting
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, LiteProcessDumpTest024, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LiteProcessDumpTest024: start.";
    constexpr uint64_t farWaitCostMs = 5000; // 5s : cancel path should return quickly
    LiteProcessDumper liteDumper;
    liteDumper.process_ = std::make_shared<DfxProcess>();
    liteDumper.unwinder_ = std::make_shared<Unwinder>();
    liteDumper.request_.type = ProcessDumpType::DUMP_TYPE_DUMP_CATCH;
    liteDumper.expectedDumpFinishTime_ = GetAbsTimeMilliSeconds(); // deadline has arrived
    auto mapA = BuildTestMapWithElf(0x1000, 0x2000, "/data/test/lite_symbol_notime.so");
    ASSERT_NE(mapA, nullptr);
    liteDumper.AddFramesToNativeTable({
        BuildNativeFrame(0x1100, mapA, "resolvedNoTime1", 0x10),
        BuildNativeFrame(0x1200, mapA, "resolvedNoTime2", 0x20)
    });
    uint64_t startTime = GetTimeMilliSeconds();
    liteDumper.SymbolizeFrames();
    // symbol completion is not deterministic after cancellation, assert cost and table integrity
    EXPECT_LT(GetTimeMilliSeconds() - startTime, farWaitCostMs);
    EXPECT_EQ(liteDumper.process_->GetNativeFramesTable().size(), 2u);
    GTEST_LOG_(INFO) << "LiteProcessDumpTest024: end.";
}

/**
 * @tc.name: GetBundleInfoUnittest001
 * @tc.desc: test GetBundleInfo func
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, GetBundleInfoUnittest001, TestSize.Level2) {
    GTEST_LOG_(INFO) << "GetBundleInfoUnittest001: start.";
#ifndef is_ohos_lite
    auto name = DumpUtils::GetSelfBundleName();
    EXPECT_TRUE(name.empty());
#endif
    GTEST_LOG_(INFO) << "GetBundleInfoUnittest001: end.";
}

/**
 * @tc.name: ProcessDumperFileTest001
 * @tc.desc: test GetFileModificationTime
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, ProcessDumperFileTest001, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "ProcessDumperFileTest001: start.";
    ProcessDumper& dumper = ProcessDumper::GetInstance();
    struct stat fileInfo = {0};
    fileInfo.st_mtime = 1700000000;

    std::string timeStr = dumper.GetFileModificationTime(fileInfo);
    EXPECT_FALSE(timeStr.empty());
    EXPECT_NE(timeStr.find("Last Modified:"), std::string::npos);
    GTEST_LOG_(INFO) << "GetFileModificationTime output: " << timeStr;
    GTEST_LOG_(INFO) << "ProcessDumperFileTest001: end.";
}

/**
 * @tc.name: ProcessDumperFileTest002
 * @tc.desc: test ReadFileContent success and fail
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, ProcessDumperFileTest002, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "ProcessDumperFileTest002: start.";
    ProcessDumper& dumper = ProcessDumper::GetInstance();
    std::string tempFile = "/data/test_read_file.log";
    std::string content = "test file content";

    FILE* fp = fopen(tempFile.c_str(), "w");
    if (fp != nullptr) {
        fprintf(fp, "%s", content.c_str());
        fclose(fp);
    }

    int fd = open(tempFile.c_str(), O_RDONLY);
    std::string readContent = dumper.ReadFileContent(fd, content.size());
    close(fd);
    EXPECT_EQ(readContent, content);

    int emptyFd = open("/data/not_exist_file.log", O_RDONLY);
    std::string emptyContent = dumper.ReadFileContent(emptyFd, 100);
    if (emptyFd >= 0) { close(emptyFd); }
    EXPECT_EQ(emptyContent, "");

    unlink(tempFile.c_str());
    GTEST_LOG_(INFO) << "ProcessDumperFileTest002: end.";
}

/**
 * @tc.name: ProcessDumperFileTest003
 * @tc.desc: test ReadFileWithTimeHeader
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, ProcessDumperFileTest003, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "ProcessDumperFileTest003: start.";
    ProcessDumper& dumper = ProcessDumper::GetInstance();
    std::string tempFile = "/data/test_header_file.log";
    std::string content = "log content";

    FILE* fp = fopen(tempFile.c_str(), "w");
    if (fp != nullptr) {
        fprintf(fp, "%s", content.c_str());
        fclose(fp);
    }

    std::string result = dumper.ReadFileWithTimeHeader(tempFile);
    EXPECT_NE(result.find("Last Modified:"), std::string::npos);
    EXPECT_NE(result.find(content), std::string::npos);

    EXPECT_EQ(dumper.ReadFileWithTimeHeader(""), "Error: File path empty");

    unlink(tempFile.c_str());
    GTEST_LOG_(INFO) << "ProcessDumperFileTest003: end.";
}

/**
 * @tc.name: ProcessDumperReadAppLogTest001
 * @tc.desc: test ReadAppLog path logic
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, ProcessDumperReadAppLogTest001, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "ProcessDumperReadAppLogTest001: start.";
    ProcessDumper& dumper = ProcessDumper::GetInstance();
    dumper.mergeLogString_ = "";
    dumper.ReadAppLog();
    EXPECT_FALSE(dumper.mergeLogString_.empty());
    GTEST_LOG_(INFO) << "ProcessDumperReadAppLogTest001: end.";
}

/**
 * @tc.name: ProcessDumperCredentialTest001
 * @tc.desc: test dump request credential validation
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, ProcessDumperCredentialTest001, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "ProcessDumperCredentialTest001: start.";
    ProcessDumper& dumper = ProcessDumper::GetInstance();
    ProcessDumpRequest backup = dumper.request_;
    dumper.request_ = {};
    dumper.request_.pid = getpid();
    dumper.request_.nsPid = getpid();
    dumper.request_.tid = gettid();
    dumper.request_.uid = getuid();
    EXPECT_TRUE(dumper.CheckRequestCredential());

    dumper.request_.uid = getuid() + 1;
    EXPECT_FALSE(dumper.CheckRequestCredential());
    dumper.request_.uid = getuid();

    dumper.request_.nsPid = getpid() + 1;
    EXPECT_FALSE(dumper.CheckRequestCredential());
    dumper.request_.nsPid = getpid();

    dumper.request_.tid = INT_MAX;
    EXPECT_FALSE(dumper.CheckRequestCredential());
    dumper.request_.tid = gettid();

    dumper.request_.pid = 0;
    EXPECT_FALSE(dumper.CheckRequestCredential());
    dumper.request_.pid = -1;
    EXPECT_FALSE(dumper.CheckRequestCredential());
    dumper.request_.pid = INT_MAX;
    dumper.request_.nsPid = INT_MAX;
    EXPECT_FALSE(dumper.CheckRequestCredential());

    long initUid = -1;
    uint64_t sigBlk = 0;
    if (GetUidAndSigBlk(1, initUid, sigBlk) && initUid != static_cast<long>(getuid())) {
        dumper.request_.pid = 1;
        dumper.request_.nsPid = 1;
        dumper.request_.tid = 1;
        EXPECT_FALSE(dumper.CheckRequestCredential());
    }
    dumper.request_ = backup;
    GTEST_LOG_(INFO) << "ProcessDumperCredentialTest001: end.";
}

/**
 * @tc.name: ProcessDumpModeUidTest001
 * @tc.desc: test minidump and liteprocessdump mode requires faultloggerd uid
 * @tc.type: FUNC
 */
HWTEST_F(ProcessDumpTest, ProcessDumpModeUidTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "ProcessDumpModeUidTest001: start.";
    const uid_t originalUid = getuid();
    EXPECT_EQ(DumpUtils::IsFaultLoggerdUid(), originalUid == OHOS::HiviewDFX::FAULTLOGGERD_UID);
    if (originalUid == 0) {
        ASSERT_EQ(setresuid(OHOS::HiviewDFX::FAULTLOGGERD_UID, OHOS::HiviewDFX::FAULTLOGGERD_UID, 0), 0);
        EXPECT_TRUE(DumpUtils::IsFaultLoggerdUid());
        ASSERT_EQ(setresuid(0, 0, 0), 0);
        EXPECT_FALSE(DumpUtils::IsFaultLoggerdUid());
    }
    GTEST_LOG_(INFO) << "ProcessDumpModeUidTest001: end.";
}
}
