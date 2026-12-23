/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "safe_reader.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <unistd.h>

#include <sys/syscall.h>
#include <sys/types.h>

SafeReader::SafeReader()
{
    if (syscall(SYS_pipe2, pfd_, O_CLOEXEC | O_NONBLOCK) != 0) {
        pfd_[PIPE_READ] = -1;
        pfd_[PIPE_WRITE] = -1;
    }
}

SafeReader::~SafeReader()
{
    if (pfd_[PIPE_READ] > 0) {
        syscall(SYS_close, pfd_[PIPE_READ]);
        pfd_[PIPE_READ] = -1;
    }
    if (pfd_[PIPE_WRITE] > 0) {
        syscall(SYS_close, pfd_[PIPE_WRITE]);
        pfd_[PIPE_WRITE] = -1;
    }
}

NO_SANITIZE size_t SafeReader::ReadableDataByPipe(uintptr_t srcAddr, size_t size, uintptr_t destAddr)
{
    if (pfd_[PIPE_WRITE] < 0) {
        return 0;
    }

    ssize_t written = OHOS_TEMP_FAILURE_RETRY(syscall(SYS_write, pfd_[PIPE_WRITE],
        reinterpret_cast<void *>(srcAddr), size));
    if (written <= 0) {
        return 0;
    }

    ssize_t bytesRead = OHOS_TEMP_FAILURE_RETRY(syscall(SYS_read, pfd_[PIPE_READ],
        reinterpret_cast<void *>(destAddr), static_cast<size_t>(written)));
    if (bytesRead < 0) {
        return 0;
    }
    return static_cast<size_t>(bytesRead);
}

NO_SANITIZE size_t SafeReader::CopyReadableBufSafe(uintptr_t destPtr, size_t destLen, uintptr_t srcPtr, size_t srcLen)
{
    size_t copeSize = std::min(destLen, srcLen);
    uintptr_t srcEndPtr = srcPtr;
    if (__builtin_add_overflow(srcPtr, copeSize, &srcEndPtr)) {
        return 0;
    }
    uintptr_t currentPtr = srcPtr;
    size_t destIndex = 0;
    while (currentPtr < srcEndPtr) {
        uintptr_t pageEndPtr = GetCurrentPageEndAddr(currentPtr);
        pageEndPtr = std::min(pageEndPtr, srcEndPtr);
        size_t copySize = pageEndPtr - currentPtr;
        size_t copied = ReadableDataByPipe(currentPtr, copySize, destPtr + destIndex);
        destIndex += copied;
        if (copied != copySize) {
            break;
        }
        currentPtr += copySize;
    }
    return destIndex;
}

uintptr_t SafeReader::GetCurrentPageEndAddr(uintptr_t addr)
{
    uintptr_t pageSize = static_cast<uintptr_t>(getpagesize());
    return (addr + pageSize) & (~(pageSize - 1));
}
