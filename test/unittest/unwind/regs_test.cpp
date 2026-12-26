/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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
#include <cstddef>
#include <ctime>
#include <securec.h>
#include <csignal>
#include <string>
#include <vector>
#include "dfx_mmap.h"
#include "dfx_memory.h"
#include "dfx_ptrace.h"
#include "dfx_regs.h"
#define private public
#define protected public
#include "dfx_regs_qut.h"
#undef protected
#undef private
#if defined(__aarch64__)
#include "unwind_arm64_define.h"
#endif
#include "dfx_test_util.h"

using namespace OHOS::HiviewDFX;
using namespace testing::ext;
using namespace std;

namespace OHOS {
namespace HiviewDFX {
class DfxRegsTest : public testing::Test {};

namespace {
#if defined(__aarch64__)
constexpr int VREGS_ARRAY_LEN = 32;

struct Aarch64CtxHead {
    uint32_t magic;
    uint32_t size;
};

struct Aarch64FpsimdContext {
    struct Aarch64CtxHead head;
    uint32_t fpsr;
    uint32_t fpcr;
    __uint128_t vregs[VREGS_ARRAY_LEN];
};

struct SignalFrameReadStub {
    uintptr_t instructionAddr = 0;
    uintptr_t magic = 0;
    uintptr_t contextAddr = 0;
    size_t readableWords = 0;
    std::vector<uintptr_t> payload;
};

int SignalFrameReadAccessMem(uintptr_t addr, uintptr_t* val, void* arg)
{
    if (val == nullptr || arg == nullptr) {
        return UNW_ERROR_INVALID_MEMORY;
    }
    auto* stub = static_cast<SignalFrameReadStub*>(arg);
    if (addr == stub->instructionAddr) {
        *val = stub->magic;
        return UNW_ERROR_NONE;
    }
    if (addr < stub->contextAddr) {
        return UNW_ERROR_INVALID_MEMORY;
    }
    uintptr_t offset = addr - stub->contextAddr;
    size_t word = static_cast<size_t>(offset / sizeof(uintptr_t));
    if ((offset % sizeof(uintptr_t)) != 0 || word >= stub->readableWords || word >= stub->payload.size()) {
        return UNW_ERROR_INVALID_MEMORY;
    }
    *val = stub->payload[word];
    return UNW_ERROR_NONE;
}
#endif

/**
 * @tc.name: DfxRegsTest001
 * @tc.desc: test DfxRegs SetRegsData & GetRegsData functions
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, DfxRegsTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxRegsTest001: start.";
    auto dfxRegs = DfxRegs::Create();
    ASSERT_NE(dfxRegs, nullptr);
    std::vector<uintptr_t> setRegs {};
    for (size_t i = 0; i < 10; i++) { // test 10 regs
        setRegs.push_back(i);
    }
    dfxRegs->SetRegsData(setRegs);
    auto getRegs = dfxRegs->GetRegsData();
    ASSERT_EQ(setRegs, getRegs);

    uintptr_t regsData[REG_LAST] = { 0 };
    dfxRegs->SetRegsData(regsData, REG_LAST);
    getRegs = dfxRegs->GetRegsData();
    for (size_t i = 0; i < getRegs.size(); i++) {
        ASSERT_EQ(regsData[i], getRegs[i]);
    }

    GTEST_LOG_(INFO) << "DfxRegsTest001: end.";
}

/**
 * @tc.name: DfxRegsTest002
 * @tc.desc: test DfxRegs GetSpecialRegisterName
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, DfxRegsTest002, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxRegsTest002: start.";
    auto dfxRegs = DfxRegs::Create();
    uintptr_t val = 0x00000001;
    dfxRegs->SetPc(val);
    ASSERT_EQ(dfxRegs->GetPc(), val);
    auto name = dfxRegs->GetSpecialRegsName(val);
    ASSERT_EQ(name, "pc");

    val = 0x00000002;
    dfxRegs->SetSp(val);
    ASSERT_EQ(dfxRegs->GetSp(), val);
    ASSERT_EQ(dfxRegs->GetSpecialRegsName(val), "sp");
    ASSERT_EQ((*dfxRegs.get())[REG_SP], val);
    ASSERT_GT(dfxRegs->RegsSize(), 0U);
    uintptr_t *regVal = &val;
    dfxRegs->SetReg(0, regVal);
    ASSERT_EQ((*dfxRegs.get())[0], *regVal);
    uintptr_t fp = 0x00000001;
    uintptr_t lr = 0x00000002;
    uintptr_t sp = 0x00000003;
    uintptr_t pc = 0x00000004;
    dfxRegs->SetSpecialRegs(fp, lr, sp, pc);
#if defined(__arm__) || defined(__aarch64__) || defined(__riscv)
    ASSERT_EQ(dfxRegs->GetSpecialRegsName(lr), "lr");
    ASSERT_EQ(dfxRegs->GetSpecialRegsName(fp), "fp");
    ASSERT_EQ(dfxRegs->GetSpecialRegsName(0x0), "");
#endif
    ASSERT_EQ(dfxRegs->GetSpecialRegsName(pc), "pc");
    ASSERT_EQ(dfxRegs->GetSpecialRegsName(sp), "sp");
    uintptr_t fpGet;
    uintptr_t lrGet;
    uintptr_t spGet;
    uintptr_t pcGet;
    dfxRegs->GetSpecialRegs(fpGet, lrGet, spGet, pcGet);
#if defined(__arm__) || defined(__aarch64__) || defined(__riscv)
    ASSERT_EQ(fp, fpGet);
    ASSERT_EQ(lr, lrGet);
#endif
    ASSERT_EQ(sp, spGet);
    ASSERT_EQ(pc, pcGet);
    ASSERT_FALSE(dfxRegs->PrintRegs().empty());
    ASSERT_FALSE(dfxRegs->PrintSpecialRegs().empty());
#if defined(__arm__) || defined(__aarch64__) || defined(__riscv)
    ASSERT_EQ(dfxRegs->GetSpecialRegsNameByIndex(REG_FP), "fp");
    ASSERT_EQ(dfxRegs->GetSpecialRegsNameByIndex(REG_LR), "lr");
#endif
    ASSERT_EQ(dfxRegs->GetSpecialRegsNameByIndex(REG_PC), "pc");
    ASSERT_EQ(dfxRegs->GetSpecialRegsNameByIndex(REG_SP), "sp");
    GTEST_LOG_(INFO) << "DfxRegsTest002: end.";
}

/**
 * @tc.name: DfxRegsTest003
 * @tc.desc: test DfxRegs CreateFromUcontext
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, DfxRegsTest003, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxRegsTest003: start.";

    ucontext_t context;
#if defined(__arm__)
    context.uc_mcontext.arm_r0 = 0; // 0 : the 1st register of arm
    context.uc_mcontext.arm_r1 = 1; // 1 : the 2st register of arm
    context.uc_mcontext.arm_r2 = 2; // 2 : the 3st register of arm
    context.uc_mcontext.arm_r3 = 3; // 3 : the 4st register of arm
    context.uc_mcontext.arm_r4 = 4; // 4 : the 5st register of arm
    context.uc_mcontext.arm_r5 = 5; // 5 : the 6st register of arm
    context.uc_mcontext.arm_r6 = 6; // 6 : the 7st register of arm
    context.uc_mcontext.arm_r7 = 7; // 7 : the 8st register of arm
    context.uc_mcontext.arm_r8 = 8; // 8 : the 9st register of arm
    context.uc_mcontext.arm_r9 = 9; // 9 : the 10st register of arm
    context.uc_mcontext.arm_r10 = 10; // 10 : the 11st register of arm
    context.uc_mcontext.arm_fp = 11; // 11 : the 12st register of arm
    context.uc_mcontext.arm_ip = 12; // 12 : the 13st register of arm
    context.uc_mcontext.arm_sp = 13; // 13 : the 14st register of arm
    context.uc_mcontext.arm_lr = 14; // 14 : the 15st register of arm
    context.uc_mcontext.arm_pc = 15; // 15 : the 16st register of arm
    context.uc_mcontext.arm_cpsr = 16; // 16 : the 17st register of arm
#elif defined(__aarch64__)
    for (int i = 0; i < 31; i++) {
        context.uc_mcontext.regs[i] = i;
    }
    context.uc_mcontext.sp = 31; // 31 : the 32st register of aarch64
    context.uc_mcontext.pc = 32; // 32 : the 33st register of aarch64
    context.uc_mcontext.pstate = 33;
    uint8_t* pMctxRes = reinterpret_cast<uint8_t*>(const_cast<long double*>(&context.uc_mcontext.__reserved[0]));
    uintptr_t* pEsr = reinterpret_cast<uintptr_t*>(pMctxRes + sizeof(Aarch64FpsimdContext) +
        sizeof(Aarch64CtxHead));
    *pEsr = 34;
#elif defined(__x86_64__)
    context.uc_mcontext.gregs[REG_RAX] = 0; // 0 : the 1st register of x86_64
    context.uc_mcontext.gregs[REG_RDX] = 1; // 1 : the 2st register of x86_64
    context.uc_mcontext.gregs[REG_RCX] = 2; // 2 : the 3st register of x86_64
    context.uc_mcontext.gregs[REG_RBX] = 3; // 3 : the 4st register of x86_64
    context.uc_mcontext.gregs[REG_RSI] = 4; // 4 : the 5st register of x86_64
    context.uc_mcontext.gregs[REG_RDI] = 5; // 5 : the 6st register of x86_64
    context.uc_mcontext.gregs[REG_RBP] = 6; // 6 : the 7st register of x86_64
    context.uc_mcontext.gregs[REG_RSP] = 7; // 7 : the 8st register of x86_64
    context.uc_mcontext.gregs[REG_R8] = 8; // 8 : the 9st register of x86_64
    context.uc_mcontext.gregs[REG_R9] = 9; // 9 : the 10st register of x86_64
    context.uc_mcontext.gregs[REG_R10] = 10; // 10 : the 11st register of x86_64
    context.uc_mcontext.gregs[REG_R11] = 11; // 11 : the 12st register of x86_64
    context.uc_mcontext.gregs[REG_R12] = 12; // 12 : the 13st register of x86_64
    context.uc_mcontext.gregs[REG_R13] = 13; // 13 : the 14st register of x86_64
    context.uc_mcontext.gregs[REG_R14] = 14; // 14 : the 15st register of x86_64
    context.uc_mcontext.gregs[REG_R15] = 15; // 15 : the 16st register of x86_64
    context.uc_mcontext.gregs[REG_RIP] = 16; // 16 : the 17st register of x86_64
#endif
    auto dfxRegs = DfxRegs::CreateFromUcontext(context);
    for (size_t i = 0; i < REG_LAST; i++) {
        ASSERT_EQ((*dfxRegs.get())[i], i);
    }
    GTEST_LOG_(INFO) << "DfxRegsTest003: end.";
}

/**
 * @tc.name: DfxRegsTest004
 * @tc.desc: test DfxRegs SetFromQutMiniRegs SetFromFpMiniRegs
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, DfxRegsTest004, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxRegsTest004: start.";
#if defined(__arm__)
    uintptr_t pushRegs[QUT_MINI_REGS_SIZE];
    for (size_t i = 0; i < QUT_MINI_REGS_SIZE; ++i) {
        pushRegs[i] = i + 1;
    }
    uintptr_t qutRegs[QUT_MINI_REGS_SIZE] = {REG_ARM_R4, REG_ARM_R7, REG_ARM_R10, REG_ARM_R11,
        REG_SP, REG_PC, REG_LR};
    uintptr_t fpRegs[FP_MINI_REGS_SIZE] = {REG_ARM_R7, REG_FP, REG_SP, REG_PC};
    auto dfxregsArm = std::make_shared<DfxRegsArm>();
    dfxregsArm->SetFromQutMiniRegs(pushRegs, QUT_MINI_REGS_SIZE);
    for (size_t i = 0; i < sizeof(qutRegs) / sizeof(qutRegs[0]); ++i) {
        ASSERT_EQ((*dfxregsArm.get())[qutRegs[i]], pushRegs[i]);
    }
    dfxregsArm->SetFromFpMiniRegs(pushRegs, FP_MINI_REGS_SIZE);
    for (size_t i = 0; i < sizeof(fpRegs) / sizeof(fpRegs[0]); ++i) {
        ASSERT_EQ((*dfxregsArm.get())[fpRegs[i]], pushRegs[i]);
    }

#elif defined(__aarch64__)
    uintptr_t pushRegs[QUT_MINI_REGS_SIZE];
    for (size_t i = 0; i < QUT_MINI_REGS_SIZE; ++i) {
        pushRegs[i] = i;
    }
    uintptr_t qutRegs[QUT_MINI_REGS_SIZE] = {REG_AARCH64_X0, REG_AARCH64_X20, REG_AARCH64_X28,
        REG_FP, REG_SP, REG_AARCH64_PC, REG_LR};
    uintptr_t fpRegs[FP_MINI_REGS_SIZE] = {REG_FP, REG_LR, REG_SP, REG_PC};
    auto dfxregsArm64 = std::make_shared<DfxRegsArm64>();
    dfxregsArm64->SetFromQutMiniRegs(pushRegs, QUT_MINI_REGS_SIZE);
    for (size_t i = 1; i < sizeof(qutRegs) / sizeof(qutRegs[0]); ++i) {
        ASSERT_EQ((*dfxregsArm64.get())[qutRegs[i]], pushRegs[i]);
    }
    dfxregsArm64->SetFromFpMiniRegs(pushRegs, FP_MINI_REGS_SIZE);
    for (size_t i = 0; i < sizeof(fpRegs) / sizeof(fpRegs[0]); ++i) {
        ASSERT_EQ((*dfxregsArm64.get())[fpRegs[i]], pushRegs[i]);
    }
#endif
    GTEST_LOG_(INFO) << "DfxRegsTest004: end.";
}

/**
 * @tc.name: DfxRegsTest005
 * @tc.desc: test DfxRegs CreateFromRegs
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, DfxRegsTest005, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxRegsTest005: start.";
#if defined(__arm__)
    uintptr_t regs[QUT_MINI_REGS_SIZE];
    for (size_t i = 0; i < QUT_MINI_REGS_SIZE; ++i) {
        regs[i] = i + 1;
    }
    uintptr_t minimal[QUT_MINI_REGS_SIZE] = {REG_ARM_R4, REG_ARM_R7, REG_ARM_R10, REG_ARM_R11,
        REG_SP, REG_PC, REG_LR};
    uintptr_t framePointer[FP_MINI_REGS_SIZE] = {REG_ARM_R7, REG_FP, REG_SP, REG_PC};
    auto dfxRegs = DfxRegs::CreateFromRegs(UnwindMode::FRAMEPOINTER_UNWIND, regs, sizeof(regs) / sizeof(regs[0]));
    for (size_t i = 0; i < sizeof(framePointer) / sizeof(framePointer[0]); ++i) {
        ASSERT_EQ((*dfxRegs.get())[framePointer[i]], regs[i]);
    }
    dfxRegs = DfxRegs::CreateFromRegs(UnwindMode::MINIMAL_UNWIND, regs, sizeof(regs) / sizeof(regs[0]));
    for (size_t i = 0; i < sizeof(minimal) / sizeof(minimal[0]); ++i) {
        ASSERT_EQ((*dfxRegs.get())[minimal[i]], regs[i]);
    }

#elif defined(__aarch64__)
    uintptr_t regs[QUT_MINI_REGS_SIZE];
    for (size_t i = 0; i < QUT_MINI_REGS_SIZE; ++i) {
        regs[i] = i;
    }
    uintptr_t minimal[QUT_MINI_REGS_SIZE] = {REG_AARCH64_X0, REG_AARCH64_X20, REG_AARCH64_X28,
        REG_FP, REG_SP, REG_PC, REG_LR};
    uintptr_t framePointer[FP_MINI_REGS_SIZE] = {REG_FP, REG_LR, REG_SP, REG_PC};
    auto dfxRegs = DfxRegs::CreateFromRegs(UnwindMode::FRAMEPOINTER_UNWIND, regs, sizeof(regs) / sizeof(regs[0]));
    for (size_t i = 1; i < sizeof(framePointer) / sizeof(framePointer[0]); ++i) {
        ASSERT_EQ((*dfxRegs.get())[framePointer[i]], regs[i]);
    }
    dfxRegs = DfxRegs::CreateFromRegs(UnwindMode::MINIMAL_UNWIND, regs, sizeof(regs) / sizeof(regs[0]));
    for (size_t i = 0; i < sizeof(minimal) / sizeof(minimal[0]); ++i) {
        ASSERT_EQ((*dfxRegs.get())[minimal[i]], regs[i]);
    }
#endif
    GTEST_LOG_(INFO) << "DfxRegsTest005: end.";
}


/**
 * @tc.name: DfxRegsTest006
 * @tc.desc: test DfxRegs CreateRemoteRegs
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, DfxRegsTest006, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxRegsTest006: start.";
    static pid_t pid = getpid();
    pid_t child = fork();
    if (child == 0) {
        DfxPtrace::Attach(pid);
        auto dfxRegs = DfxRegs::CreateRemoteRegs(pid);
        constexpr size_t maxIdx = 100;
        EXPECT_NE(dfxRegs->GetReg(0), nullptr);
        EXPECT_EQ(dfxRegs->GetReg(maxIdx), nullptr);
        uintptr_t value = 0;
        dfxRegs->SetReg(maxIdx, &value);
#if defined(__arm__) || defined(__aarch64__) || defined(__riscv)
        uintptr_t fp = 0x80;
        dfxRegs->SetFp(fp);
        EXPECT_EQ(dfxRegs->GetFp(), fp);
#endif
        DfxPtrace::Detach(pid);
        CheckAndExit(HasFailure());
    }
    int status;
    wait(&status);
    ASSERT_EQ(status, 0);
    GTEST_LOG_(INFO) << "DfxRegsTest006: end.";
}

/**
 * @tc.name: DfxRegsTest007
 * @tc.desc: test CreateFromRegs DWARF_UNWIND uses size param instead of REG_LAST
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, DfxRegsTest007, TestSize.Level2)
{
    uintptr_t regs[33] = {0};
    for (size_t i = 0; i < 33; ++i) {
        regs[i] = i + 0x100;
    }
    auto dfxRegs = DfxRegs::CreateFromRegs(UnwindMode::DWARF_UNWIND, regs, 33);
    ASSERT_TRUE(dfxRegs != nullptr);
    uintptr_t regsSmall[16] = {0};
    for (size_t i = 0; i < 16; ++i) {
        regsSmall[i] = i + 0x200;
    }
    auto dfxRegsSmall = DfxRegs::CreateFromRegs(UnwindMode::DWARF_UNWIND, regsSmall, 16);
    ASSERT_TRUE(dfxRegsSmall != nullptr);
}

/**
 * @tc.name: DfxRegsTest008
 * @tc.desc: test CreateFromRegs DWARF_UNWIND with size=0
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, DfxRegsTest008, TestSize.Level2)
{
    uintptr_t regs[33] = {1};
    auto dfxRegs = DfxRegs::CreateFromRegs(UnwindMode::DWARF_UNWIND, regs, 0);
    ASSERT_TRUE(dfxRegs != nullptr);
    ASSERT_EQ(dfxRegs->GetRegsData()[0], 0u);
}

/**
 * @tc.name: DfxRegsTest009
 * @tc.desc: test CreateFromRegs DWARF_UNWIND with size exceeding RegsSize
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, DfxRegsTest009, TestSize.Level2)
{
    uintptr_t regs[33] = {0};
    for (size_t i = 0; i < 33; ++i) {
        regs[i] = i + 0x300;
    }
    auto dfxRegs = DfxRegs::CreateFromRegs(UnwindMode::DWARF_UNWIND, regs, 100);
    ASSERT_TRUE(dfxRegs != nullptr);
    ASSERT_EQ(dfxRegs->GetRegsData().size(), static_cast<size_t>(dfxRegs->RegsSize()));
}

/**
 * @tc.name: DfxRegsQutAutoTest001
 * @tc.desc: test SetQutRegsAuto honours the explicit lock and skips equal sets
 * @tc.type: FUNC
 */
#if defined(__aarch64__)
HWTEST_F(DfxRegsTest, DfxRegsQutAutoTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxRegsQutAutoTest001: start.";
    // preserve the global register set across the test
    std::vector<uint16_t> saved = DfxRegsQut::GetQutRegs();
    bool savedLocked = DfxRegsQut::qutRegsLocked_;

    const std::vector<uint16_t> small = {REG_FP, REG_SP, REG_PC};
    const std::vector<uint16_t> wide = {REG_FP, REG_SP, REG_PC, REG_LR, REG_EH};
    // default set: same content is not reapplied
    DfxRegsQut::qutRegsLocked_ = false;
    DfxRegsQut::qutRegs_ = small;
    EXPECT_FALSE(DfxRegsQut::SetQutRegsAuto(small));
    // a different set is applied and returned
    EXPECT_TRUE(DfxRegsQut::SetQutRegsAuto(wide));
    EXPECT_EQ(DfxRegsQut::GetQutRegs().size(), static_cast<size_t>(5)); // 5 : wide set
    // once locked explicitly nothing is applied anymore
    DfxRegsQut::SetQutRegs(small);
    EXPECT_TRUE(DfxRegsQut::qutRegsLocked_);
    EXPECT_FALSE(DfxRegsQut::SetQutRegsAuto(wide));

    DfxRegsQut::qutRegs_ = saved;
    DfxRegsQut::qutRegsLocked_ = savedLocked;
    GTEST_LOG_(INFO) << "DfxRegsQutAutoTest001: end.";
}

/**
 * @tc.name: DfxRegsDexPcTest001
 * @tc.desc: test the dex pc accessors on the regs base class
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, DfxRegsDexPcTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxRegsDexPcTest001: start.";
    auto regs = std::make_shared<DfxRegsArm64>();
    EXPECT_FALSE(regs->DexPcSeen());
    EXPECT_EQ(regs->DexPc(), static_cast<uintptr_t>(0));
    regs->SetDexPc(0x1234);
    regs->SetDexPcSeen(true);
    EXPECT_TRUE(regs->DexPcSeen());
    EXPECT_EQ(regs->DexPc(), static_cast<uintptr_t>(0x1234));
    regs->SetDexPcSeen(false);
    EXPECT_FALSE(regs->DexPcSeen());
    GTEST_LOG_(INFO) << "DfxRegsDexPcTest001: end.";
}

/**
 * @tc.name: DfxRegsSignalFrameReadTest001
 * @tc.desc: test a short signal frame read is rejected without changing the register snapshot
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, DfxRegsSignalFrameReadTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxRegsSignalFrameReadTest001: start.";
    auto regs = DfxRegs::Create();
    ASSERT_NE(regs, nullptr);
    EXPECT_FALSE(regs->StepIfSignalFrame(0, nullptr));

    auto accessors = std::make_shared<UnwindAccessors>();
    accessors->AccessMem = &SignalFrameReadAccessMem;
    auto memory = std::make_shared<DfxMemory>(UNWIND_TYPE_CUSTOMIZE, accessors);
    ASSERT_NE(memory, nullptr);

    SignalFrameReadStub stub;
    stub.instructionAddr = 0x10014000;
    stub.magic = 0xd4000001d2801168ULL;
    uintptr_t stackPointer = 0x20000000;
    stub.contextAddr = stackPointer + sizeof(siginfo_t) + 0xb0 + 0x08;
    for (uintptr_t i = 0; i < REG_LAST; ++i) {
        stub.payload.push_back(0x11110000ULL + i);
    }
    memory->SetCtx(&stub);
    regs->SetSp(stackPointer);
    std::vector<uintptr_t> before = regs->GetRegsData();

    // Only the first register word is readable: the whole update must be rejected.
    stub.readableWords = 1;
    EXPECT_FALSE(regs->StepIfSignalFrame(stub.instructionAddr, memory));
    EXPECT_EQ(regs->GetRegsData(), before);

    // A complete frame replaces the register snapshot.
    stub.readableWords = stub.payload.size();
    EXPECT_TRUE(regs->StepIfSignalFrame(stub.instructionAddr, memory));
    EXPECT_EQ(regs->GetRegsData(), stub.payload);
    GTEST_LOG_(INFO) << "DfxRegsSignalFrameReadTest001: end.";
}
#endif

/**
 * @tc.name: DfxRegsNullMiniRegsTest001
 * @tc.desc: test CreateFromRegs rejects a null mini register buffer
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, DfxRegsNullMiniRegsTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxRegsNullMiniRegsTest001: start.";
    auto fpRegs = DfxRegs::CreateFromRegs(UnwindMode::FRAMEPOINTER_UNWIND, nullptr, FP_MINI_REGS_SIZE);
    ASSERT_NE(fpRegs, nullptr);
    auto qutRegs = DfxRegs::CreateFromRegs(UnwindMode::MINIMAL_UNWIND, nullptr, QUT_MINI_REGS_SIZE);
    ASSERT_NE(qutRegs, nullptr);
    GTEST_LOG_(INFO) << "DfxRegsNullMiniRegsTest001: end.";
}

#if defined(__aarch64__)
/**
 * @tc.name: Arm64SignalContextTest
 * @tc.desc: Restore the entire saved register block only after a complete read.
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, Arm64SignalContextTest, TestSize.Level2)
{
    constexpr uint64_t sigreturn = 0xd4000001d2801168ULL;
    constexpr uintptr_t stack = sizeof(sigreturn);
    constexpr size_t start = stack + sizeof(siginfo_t) + offsetof(ucontext_t, uc_mcontext.regs);
    std::vector<uintptr_t> saved(REG_LAST);
    for (size_t i = 0; i < saved.size(); ++i) {
        saved[i] = i + 1;
    }
    const size_t bytes = saved.size() * sizeof(uintptr_t);
    std::vector<uint8_t> image(start + bytes);
    ASSERT_EQ(memcpy_s(image.data(), image.size(), &sigreturn, sizeof(sigreturn)), 0);
    ASSERT_EQ(memcpy_s(image.data() + start, bytes, saved.data(), bytes), 0);
    auto regs = DfxRegs::Create();
    regs->SetSp(stack);
    auto before = regs->GetRegsData();
    auto partial = std::make_shared<DfxMmap>();
    ASSERT_TRUE(partial->Init(std::vector<uint8_t>(image.begin(), image.end() - 1)));
    EXPECT_FALSE(regs->StepIfSignalFrame(0, partial));
    EXPECT_EQ(regs->GetRegsData(), before);

    auto complete = std::make_shared<DfxMmap>();
    ASSERT_TRUE(complete->Init(std::move(image)));
    ASSERT_TRUE(regs->StepIfSignalFrame(0, complete));
    EXPECT_EQ(regs->GetRegsData(), saved);
}
#endif

#if defined(__loongarch_lp64)
/**
 * @tc.name: LoongArchSignalContextTest
 * @tc.desc: A signal context stores PC before the thirty-two general registers.
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, LoongArchSignalContextTest, TestSize.Level2)
{
    constexpr uint64_t sigreturn = 0x002b000003822c0bULL;
    constexpr uintptr_t stack = sizeof(sigreturn);
    constexpr size_t start = stack + sizeof(siginfo_t);
    constexpr uintptr_t savedPc = 0x2000;
    constexpr uintptr_t savedSp = 0x3000;
    ucontext_t context {};
    context.uc_mcontext.__pc = savedPc;
    context.uc_mcontext.__gregs[REG_SP] = savedSp;
    context.uc_mcontext.__gregs[REG_LOONGARCH64_R31] = savedPc + 1;
    std::vector<uint8_t> image(start + sizeof(context));
    ASSERT_EQ(memcpy_s(image.data(), image.size(), &sigreturn, sizeof(sigreturn)), 0);
    ASSERT_EQ(memcpy_s(image.data() + start, sizeof(context), &context, sizeof(context)), 0);
    auto regs = DfxRegs::Create();
    regs->SetSp(stack);
    auto before = regs->GetRegsData();
    auto partial = std::make_shared<DfxMmap>();
    constexpr size_t prefixSize = start + offsetof(ucontext_t, uc_mcontext.__gregs) + sizeof(uintptr_t);
    ASSERT_TRUE(partial->Init(std::vector<uint8_t>(image.begin(), image.begin() + prefixSize)));
    EXPECT_FALSE(regs->StepIfSignalFrame(0, partial));
    EXPECT_EQ(regs->GetRegsData(), before);

    auto complete = std::make_shared<DfxMmap>();
    ASSERT_TRUE(complete->Init(std::move(image)));
    ASSERT_TRUE(regs->StepIfSignalFrame(0, complete));
    EXPECT_EQ(regs->GetPc(), savedPc);
    EXPECT_EQ(regs->GetSp(), savedSp);
    EXPECT_EQ((*regs)[REG_LOONGARCH64_R31], savedPc + 1);
}
#endif

#if defined(__arm__) || (defined(__riscv) && __riscv_xlen == 64) || defined(__x86_64__)
/**
 * @tc.name: SignalFrameGuardTest
 * @tc.desc: null memory or a non-sigreturn pc must not alter the register file
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, SignalFrameGuardTest, TestSize.Level2)
{
    auto regs = DfxRegs::Create();
    auto before = regs->GetRegsData();
    EXPECT_FALSE(regs->StepIfSignalFrame(0, nullptr));
    EXPECT_EQ(regs->GetRegsData(), before);

    auto memory = std::make_shared<DfxMmap>();
    std::vector<uint8_t> image(64, 0); // 64 : not a sigreturn trampoline
    ASSERT_TRUE(memory->Init(std::move(image)));
    EXPECT_FALSE(regs->StepIfSignalFrame(0, memory));
    EXPECT_EQ(regs->GetRegsData(), before);
}
#endif

#if defined(__riscv) && __riscv_xlen == 64
/**
 * @tc.name: Riscv64SignalContextShortReadTest
 * @tc.desc: Restore the saved register block only after a complete read.
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, Riscv64SignalContextShortReadTest, TestSize.Level2)
{
    constexpr uint64_t sigreturn = 0x0000007308b00893ULL;
    constexpr uintptr_t stack = sizeof(sigreturn);
    constexpr size_t start = stack + sizeof(siginfo_t) + offsetof(ucontext_t, uc_mcontext.__gregs);
    std::vector<uintptr_t> saved(REG_LAST);
    for (size_t i = 0; i < saved.size(); ++i) {
        saved[i] = i + 1;
    }
    const size_t bytes = saved.size() * sizeof(uintptr_t);
    std::vector<uint8_t> image(start + bytes);
    ASSERT_EQ(memcpy_s(image.data(), image.size(), &sigreturn, sizeof(sigreturn)), 0);
    ASSERT_EQ(memcpy_s(image.data() + start, bytes, saved.data(), bytes), 0);
    auto regs = DfxRegs::Create();
    regs->SetSp(stack);
    auto before = regs->GetRegsData();
    auto partial = std::make_shared<DfxMmap>();
    ASSERT_TRUE(partial->Init(std::vector<uint8_t>(image.begin(), image.end() - 1)));
    EXPECT_FALSE(regs->StepIfSignalFrame(0, partial));
    EXPECT_EQ(regs->GetRegsData(), before);
    auto complete = std::make_shared<DfxMmap>();
    ASSERT_TRUE(complete->Init(std::move(image)));
    ASSERT_TRUE(regs->StepIfSignalFrame(0, complete));
    EXPECT_EQ(regs->GetRegsData(), saved);
}
#endif

#if defined(__x86_64__)
/**
 * @tc.name: X8664SignalContextShortReadTest
 * @tc.desc: A truncated mcontext read must not alter the register file.
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, X8664SignalContextShortReadTest, TestSize.Level2)
{
    constexpr uint64_t sigreturn = 0x0f0000000fc0c748ULL;
    constexpr uint16_t syscall = 0x0f05;
    constexpr uintptr_t stack = 0x40;
    constexpr size_t start = stack + offsetof(ucontext_t, uc_mcontext);
    const size_t bytes = sizeof(ucontext_t{}.uc_mcontext);
    std::vector<uint8_t> image(start + bytes, 0);
    ASSERT_EQ(memcpy_s(image.data(), image.size(), &sigreturn, sizeof(sigreturn)), 0);
    ASSERT_EQ(memcpy_s(image.data() + sizeof(sigreturn), image.size() - sizeof(sigreturn),
        &syscall, sizeof(syscall)), 0);
    auto regs = DfxRegs::Create();
    regs->SetSp(stack);
    auto before = regs->GetRegsData();
    auto partial = std::make_shared<DfxMmap>();
    ASSERT_TRUE(partial->Init(std::vector<uint8_t>(image.begin(), image.end() - 1)));
    EXPECT_FALSE(regs->StepIfSignalFrame(0, partial));
    EXPECT_EQ(regs->GetRegsData(), before);
    auto complete = std::make_shared<DfxMmap>();
    ASSERT_TRUE(complete->Init(std::move(image)));
    EXPECT_TRUE(regs->StepIfSignalFrame(0, complete));
}
#endif

#if defined(__arm__)
/**
 * @tc.name: ArmSignalContextShortReadTest
 * @tc.desc: A truncated signal register block must not alter the register file.
 * @tc.type: FUNC
 */
HWTEST_F(DfxRegsTest, ArmSignalContextShortReadTest, TestSize.Level2)
{
    constexpr uint32_t sigreturn = 0xe3a070ad; // mov r7, #0xad (rt_sigreturn)
    constexpr uintptr_t stack = sizeof(sigreturn);
    constexpr size_t start = stack + sizeof(siginfo_t) + 0x14 + 0xc;
    const size_t bytes = REG_LAST * sizeof(uintptr_t);
    std::vector<uint8_t> image(start + bytes, 0);
    ASSERT_EQ(memcpy_s(image.data(), image.size(), &sigreturn, sizeof(sigreturn)), 0);
    auto regs = DfxRegs::Create();
    regs->SetSp(stack);
    auto before = regs->GetRegsData();
    auto partial = std::make_shared<DfxMmap>();
    ASSERT_TRUE(partial->Init(std::vector<uint8_t>(image.begin(), image.end() - 1)));
    EXPECT_FALSE(regs->StepIfSignalFrame(0, partial));
    EXPECT_EQ(regs->GetRegsData(), before);
}
#endif
}
} // namespace HiviewDFX
} // namespace OHOS
