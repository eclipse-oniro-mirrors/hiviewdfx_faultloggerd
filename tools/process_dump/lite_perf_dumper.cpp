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

#include "lite_perf_dumper.h"

#include <algorithm>
#include <cerrno>
#include <cinttypes>
#include <securec.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#include "dfx_define.h"
#include "dfx_dump_request.h"
#include "dfx_dump_res.h"
#include "dfx_log.h"
#include "dfx_trace.h"
#include "dfx_util.h"
#include "faultloggerd_client.h"
#include "lperf_event_record.h"
#include "lperf_events.h"
#include "lperf_record.h"
#include "proc_util.h"

namespace OHOS {
namespace HiviewDFX {
namespace {
#undef LOG_DOMAIN
#undef LOG_TAG
#define LOG_DOMAIN 0xD002D11
#define LOG_TAG "DfxLitePerfDump"
}

LitePerfDumper &LitePerfDumper::GetInstance()
{
    static LitePerfDumper ins;
    return ins;
}

void LitePerfDumper::Perf(int requestFd)
{
    LitePerfParam lperf;
    PerfProcess(lperf, requestFd);
}

int LitePerfDumper::PerfProcess(LitePerfParam& lperf, int requestFd)
{
    DFX_TRACE_SCOPED("PerfProcess");
    int ret = ReadLperfAndCheck(lperf, requestFd);
    if (ret < 0) {
        return ret;
    }

    int pipeWriteFd[PIPE_NUM_SZ] = { -1, -1};
    if (RequestLitePerfPipeFd(FaultLoggerPipeType::PIPE_FD_WRITE, pipeWriteFd, 0, false) != 0) {
        DFXLOGE("%{public}s request pipe failed, err:%{public}d", __func__, errno);
        return -1;
    }
    
    return PerfRecord(pipeWriteFd, lperf);
}

int LitePerfDumper::PerfRecord(const int (&pipeWriteFd)[2], LitePerfParam& lperf) const
{
    SmartFd bufFd(pipeWriteFd[PIPE_BUF_INDEX]);
    SmartFd resFd(pipeWriteFd[PIPE_RES_INDEX]);

    std::vector<int> lperfTids;
    for (auto i = 0; i < MAX_SAMPLE_TIDS; ++i) {
        if (lperf.tids[i] <= 0) {
            continue;
        }
        DFXLOGI("perf tid(%{public}d).", lperf.tids[i]);
        lperfTids.emplace_back(lperf.tids[i]);
    }

    LperfRecord record;
    int res = record.StartProcessSampling(lperf.pid, lperfTids, lperf.freq, lperf.durationMs);
    if (res == 0) {
        std::string data;
        if (record.CollectSampleStack(data) == 0) {
            size_t nwrite = WriteSampleData(bufFd.GetFd(), data);
            if (nwrite != data.size()) {
                res = -1;
            }
        }
    }
    ssize_t nresWrite = OHOS_TEMP_FAILURE_RETRY(write(resFd.GetFd(), &res, sizeof(res)));
    if (nresWrite != static_cast<ssize_t>(sizeof(res))) {
        DFXLOGE("%{public}s write res fail, err:%{public}d", __func__, errno);
        return -1;
    }
    record.FinishProcessSampling();
    return 0;
}

size_t LitePerfDumper::WriteSampleData(int bufFd, const std::string& data) const
{
    size_t nwrite = WriteStringMsg(bufFd, data);
    if (nwrite != data.size()) {
        DFXLOGE("%{public}s write fail, written %{public}zu/%{public}zu", __func__, nwrite, data.size());
    }
    return nwrite;
}

int32_t LitePerfDumper::ReadLperfAndCheck(LitePerfParam& lperf, int requestFd)
{
    DFX_TRACE_SCOPED("ReadRequestAndCheck");
    ssize_t readCount = OHOS_TEMP_FAILURE_RETRY(read(requestFd, &lperf, sizeof(LitePerfParam)));
    if (readCount != static_cast<long>(sizeof(LitePerfParam))) {
        DFXLOGE("Failed to read LitePerfParam(%{public}d), readCount(%{public}zd).", errno, readCount);
        return -1;
    }
    if (lperf.pid <= 0) {
        DFXLOGE("Invalid liteperf request pid(%{public}d).", lperf.pid);
        return -1;
    }
    uid_t currentUid = getuid();
    long targetUid = -1;
    uint64_t sigBlk = 0;
    if (!GetUidAndSigBlk(lperf.pid, targetUid, sigBlk)) {
        DFXLOGE("Failed to get uid of liteperf target pid(%{public}d).", lperf.pid);
        return -1;
    }
    if (targetUid < 0 || targetUid != static_cast<long>(currentUid)) {
        DFXLOGE("Liteperf target uid(%{public}ld) mismatch processdump uid(%{public}u), pid(%{public}d).",
            targetUid, static_cast<uint32_t>(currentUid), lperf.pid);
        return -1;
    }
    bool hasValidTid = false;
    for (int i = 0; i < MAX_SAMPLE_TIDS; ++i) {
        int tid = lperf.tids[i];
        if (tid <= 0) {
            continue;
        }
        std::string taskPath = "/proc/" + std::to_string(lperf.pid) + "/task/" + std::to_string(tid);
        struct stat taskStat = {};
        if (stat(taskPath.c_str(), &taskStat) != 0 || !S_ISDIR(taskStat.st_mode)) {
            DFXLOGW("Liteperf target tid(%{public}d) does not belong to pid(%{public}d), remove it.",
                tid, lperf.pid);
            lperf.tids[i] = 0;
            continue;
        }
        hasValidTid = true;
    }
    if (!hasValidTid) {
        DFXLOGE("Liteperf request has no valid tid.");
        return -1;
    }
    return 0;
}

} // namespace HiviewDFX
} // namespace OHOS
