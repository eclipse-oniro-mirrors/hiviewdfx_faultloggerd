/*
 * Copyright (c) 2021-2023 Huawei Device Co., Ltd.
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

#if defined(__arm__)
#include "dfx_regs.h"

#include <algorithm>
#include <securec.h>
#include "dfx_define.h"
#include "dfx_log.h"
#include "string_printf.h"

#define ARM_NR_sigreturn 119
#define ARM_NR_rt_sigreturn 173
#define ARM_NR_OABI_SYSCALL_BASE 0x900000

/* ARM EABI sigreturn (the syscall number is loaded into r7) */
#define MOV_R7_SIGRETURN (0xe3a07000UL | ARM_NR_sigreturn)
#define MOV_R7_RT_SIGRETURN (0xe3a07000UL | ARM_NR_rt_sigreturn)

/* ARM OABI sigreturn (using SWI) */
#define ARM_SIGRETURN (0xef000000UL | ARM_NR_sigreturn | ARM_NR_OABI_SYSCALL_BASE)
#define ARM_RT_SIGRETURN (0xef000000UL | ARM_NR_rt_sigreturn | ARM_NR_OABI_SYSCALL_BASE)

/* Thumb sigreturn (two insns, syscall number is loaded into r7) */
#define THUMB_SIGRETURN (0xdf00UL << 16 | 0x2700 | ARM_NR_sigreturn)
#define THUMB_RT_SIGRETURN (0xdf00UL << 16 | 0x2700 | ARM_NR_rt_sigreturn)

/* Thumb2 sigreturn (mov.w r7, $SYS_ify(rt_sigreturn/sigreturn)) */
#define THUMB2_SIGRETURN (((0x0700 | ARM_NR_sigreturn) << 16) | 0xf04f)
#define THUMB2_RT_SIGRETURN (((0x0700 | ARM_NR_rt_sigreturn) << 16) | 0xf04f)

namespace OHOS {
namespace HiviewDFX {
void DfxRegsArm::SetFromUcontext(const ucontext_t& context)
{
    if (regsData_.size() < REG_LAST) {
        return;
    }
    regsData_[REG_ARM_R0] = static_cast<uintptr_t>(context.uc_mcontext.arm_r0);
    regsData_[REG_ARM_R1] = static_cast<uintptr_t>(context.uc_mcontext.arm_r1);
    regsData_[REG_ARM_R2] = static_cast<uintptr_t>(context.uc_mcontext.arm_r2);
    regsData_[REG_ARM_R3] = static_cast<uintptr_t>(context.uc_mcontext.arm_r3);
    regsData_[REG_ARM_R4] = static_cast<uintptr_t>(context.uc_mcontext.arm_r4);
    regsData_[REG_ARM_R5] = static_cast<uintptr_t>(context.uc_mcontext.arm_r5);
    regsData_[REG_ARM_R6] = static_cast<uintptr_t>(context.uc_mcontext.arm_r6);
    regsData_[REG_ARM_R7] = static_cast<uintptr_t>(context.uc_mcontext.arm_r7);
    regsData_[REG_ARM_R8] = static_cast<uintptr_t>(context.uc_mcontext.arm_r8);
    regsData_[REG_ARM_R9] = static_cast<uintptr_t>(context.uc_mcontext.arm_r9);
    regsData_[REG_ARM_R10] = static_cast<uintptr_t>(context.uc_mcontext.arm_r10);
    regsData_[REG_ARM_R11] = static_cast<uintptr_t>(context.uc_mcontext.arm_fp);
    regsData_[REG_ARM_R12] = static_cast<uintptr_t>(context.uc_mcontext.arm_ip);
    regsData_[REG_ARM_R13] = static_cast<uintptr_t>(context.uc_mcontext.arm_sp);
    regsData_[REG_ARM_R14] = static_cast<uintptr_t>(context.uc_mcontext.arm_lr);
    regsData_[REG_ARM_R15] = static_cast<uintptr_t>(context.uc_mcontext.arm_pc);
    regsData_[REG_ARM_CPSR] = static_cast<uintptr_t>(context.uc_mcontext.arm_cpsr);
}

void DfxRegsArm::SetFromFpMiniRegs(const uintptr_t* regs, const size_t size)
{
    if (regs == nullptr || size < FP_MINI_REGS_SIZE) {
        DFXLOGU("SetFromFpMiniRegs: null regs or bad size");
        return;
    }
    regsData_[REG_ARM_R7] = regs[0]; // 0: R7 offset
    regsData_[REG_ARM_R11] = regs[1]; // 1: R11 offset
    regsData_[REG_SP] = regs[2]; // 2 : sp offset
    regsData_[REG_PC] = regs[3]; // 3 : pc offset
}

void DfxRegsArm::SetFromQutMiniRegs(const uintptr_t* regs, const size_t size)
{
    if (regs == nullptr || size < QUT_MINI_REGS_SIZE) {
        DFXLOGU("SetFromQutMiniRegs: null regs or bad size");
        return;
    }
    regsData_[REG_ARM_R4] = regs[0]; // 0 : r4 offset
    regsData_[REG_ARM_R7] = regs[1]; // 1 : r7 offset
    regsData_[REG_ARM_R10] = regs[2]; // 2 : r10 offset
    regsData_[REG_ARM_R11] = regs[3]; // 3 : r11 offset
    regsData_[REG_SP] = regs[4];  // 4 : sp offset
    regsData_[REG_PC] = regs[5];  // 5 : pc offset
    regsData_[REG_LR] = regs[6];  // 6 : lr offset
}

bool DfxRegsArm::SetPcFromReturnAddress(MAYBE_UNUSED std::shared_ptr<DfxMemory> memory)
{
    uintptr_t lr = regsData_[REG_LR];
    if (regsData_[REG_PC] == lr) {
        return false;
    }
    regsData_[REG_PC] = lr;
    return true;
}

std::string DfxRegsArm::PrintRegs() const
{
    char buf[REGS_PRINT_LEN] = {0};
    auto regs = GetRegsData();

    BufferPrintf(buf, sizeof(buf), "r0:%08x r1:%08x r2:%08x r3:%08x\n", \
        regs[REG_ARM_R0], regs[REG_ARM_R1], regs[REG_ARM_R2], regs[REG_ARM_R3]);

    BufferPrintf(buf + strlen(buf), sizeof(buf) - strlen(buf), "r4:%08x r5:%08x r6:%08x r7:%08x\n", \
        regs[REG_ARM_R4], regs[REG_ARM_R5], regs[REG_ARM_R6], regs[REG_ARM_R7]);

    BufferPrintf(buf + strlen(buf), sizeof(buf) - strlen(buf), "r8:%08x r9:%08x r10:%08x\n", \
        regs[REG_ARM_R8], regs[REG_ARM_R9], regs[REG_ARM_R10]);

    BufferPrintf(buf + strlen(buf), sizeof(buf) - strlen(buf), "fp:%08x ip:%08x sp:%08x lr:%08x pc:%08x\n", \
        regs[REG_ARM_R11], regs[REG_ARM_R12], regs[REG_ARM_R13], regs[REG_ARM_R14], regs[REG_ARM_R15]);

    BufferPrintf(buf + strlen(buf), sizeof(buf) - strlen(buf), "cpsr:%08x\n", regs[REG_ARM_CPSR]);
    std::string regString = StringPrintf("Registers:\n%s", buf);
    return regString;
}

namespace {
constexpr uintptr_t ARM_UC_MCONTEXT_OFFSET = 0x14; // arm ucontext uc_mcontext offset
constexpr uintptr_t ARM_R0_OFFSET = 0xc;           // r0 offset within the mcontext
constexpr uintptr_t ARM_RT_SIGINFO_GAP = 8;        // eight bytes gap before siginfo
constexpr uint32_t ARM_NON_RT_MAGIC = 0x5ac3c35a;  // non-RT siginfo marker

bool IsNonRtSigreturn(uint32_t data)
{
    return data == MOV_R7_SIGRETURN || data == ARM_SIGRETURN ||
        data == THUMB_SIGRETURN || data == THUMB2_SIGRETURN;
}

bool IsRtSigreturn(uint32_t data)
{
    return data == MOV_R7_RT_SIGRETURN || data == ARM_RT_SIGRETURN ||
        data == THUMB_RT_SIGRETURN || data == THUMB2_RT_SIGRETURN;
}

bool ArmSignalAddr(uintptr_t spAddr, uintptr_t offset, uintptr_t& scAddr)
{
    if (__builtin_add_overflow(spAddr, offset, &scAddr)) {
        DFXLOGU("signal frame address overflow");
        return false;
    }
    return true;
}

// non-RT __restore: SP + uc_mcontext + r0 (when siginfo marker present) else SP + r0.
bool ArmNonRtContextAddr(DfxMemory& memory, uintptr_t spAddr, uintptr_t& scAddr)
{
    uint32_t data = 0;
    if (!memory.Read<uint32_t>(spAddr, &data, false)) {
        return false;
    }
    const uintptr_t offset = (data == ARM_NON_RT_MAGIC) ? ARM_UC_MCONTEXT_OFFSET + ARM_R0_OFFSET : ARM_R0_OFFSET;
    return ArmSignalAddr(spAddr, offset, scAddr);
}

// RT __restore_rt: SP + [8 +] sizeof(siginfo_t) + uc_mcontext + r0.
bool ArmRtContextAddr(DfxMemory& memory, uintptr_t spAddr, uintptr_t& scAddr)
{
    uint32_t data = 0;
    if (!memory.Read<uint32_t>(spAddr, &data, false)) {
        return false;
    }
    const uintptr_t base = sizeof(siginfo_t) + ARM_UC_MCONTEXT_OFFSET + ARM_R0_OFFSET;
    const uintptr_t offset = (data == spAddr + ARM_RT_SIGINFO_GAP) ? base + ARM_RT_SIGINFO_GAP : base;
    return ArmSignalAddr(spAddr, offset, scAddr);
}
} // namespace

bool DfxRegsArm::StepIfSignalFrame(uintptr_t pc, std::shared_ptr<DfxMemory> memory)
{
    if (memory == nullptr || regsData_.size() < REG_LAST) {
        return false;
    }
    // The least bit denotes thumb/arm mode. Do not read there.
    pc = pc & ~0x1;
    uint32_t data = 0;
    if (!memory->Read<uint32_t>(pc, &data, false)) {
        return false;
    }
    DFXLOGU("data: %{public}x", data);
    uintptr_t scAddr = 0;
    const uintptr_t spAddr = regsData_[REG_SP];
    if (IsNonRtSigreturn(data)) {
        if (!ArmNonRtContextAddr(*memory, spAddr, scAddr)) {
            return false;
        }
    } else if (IsRtSigreturn(data)) {
        if (!ArmRtContextAddr(*memory, spAddr, scAddr)) {
            return false;
        }
    }
    if (scAddr == 0) {
        DFXLOGU("StepIfSignalFrame: invalid signal context address");
        return false;
    }
    DFXLOGU("scAddr: %{public}x", scAddr);
    uintptr_t saved[REG_LAST] {};
    if (!memory->Read(scAddr, &saved)) {
        DFXLOGU("Read signal frame registers failed");
        return false;
    }
    std::copy_n(saved, REG_LAST, regsData_.begin());
    return true;
}
} // namespace HiviewDFX
} // namespace OHOS
#endif
