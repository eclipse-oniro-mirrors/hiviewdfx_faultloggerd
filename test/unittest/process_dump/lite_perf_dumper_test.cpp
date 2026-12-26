/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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
#include <cerrno>
#include <csignal>
#include <cstring>
#include <securec.h>
#include <sys/wait.h>
#include <unistd.h>

#include "dfx_define.h"
#include "dfx_dump_request.h"
#include "lite_perf_dumper.h"

using namespace OHOS::HiviewDFX;
using namespace testing::ext;

namespace OHOS {
namespace HiviewDFX {
class LitePerfDumperTest : public testing::Test {};
} // namespace HiviewDFX
} // namespace OHOS

namespace {
/**
 * @tc.name: LitePerfDumperPerf
 * @tc.desc: test LitePerfDumper perf with invalid fd
 * @tc.type: FUNC
 */
HWTEST_F(LitePerfDumperTest, LitePerfDumper_Perf_001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LitePerfDumper_Perf_001: start.";
    LitePerfParam lperf;
    (void)memset_s(&lperf, sizeof(lperf), 0, sizeof(lperf));
    int32_t ret = LitePerfDumper::GetInstance().ReadLperfAndCheck(lperf, -1);
    ASSERT_EQ(ret, -1);
    LitePerfDumper::GetInstance().Perf(-1);
    GTEST_LOG_(INFO) << "LitePerfDumper_Perf_001: end.";
}

/**
 * @tc.name: LitePerfDumperReadLperfAndCheck
 * @tc.desc: test LitePerfDumper reading and checking lite perf param with insufficient data
 * @tc.type: FUNC
 */
HWTEST_F(LitePerfDumperTest, LitePerfDumper_ReadLperfAndCheck_002, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LitePerfDumper_ReadLperfAndCheck_002: start.";
    int fds[2] = {-1, -1};
    if (pipe(fds) == 0) {
        LitePerfParam lperf;
        char smallData[4] = {0};
        write(fds[1], smallData, sizeof(smallData));
        close(fds[1]);
        int32_t ret = LitePerfDumper::GetInstance().ReadLperfAndCheck(lperf, fds[0]);
        ASSERT_EQ(ret, -1);
        close(fds[0]);
    }
    GTEST_LOG_(INFO) << "LitePerfDumper_ReadLperfAndCheck_002: end.";
}

static int32_t CheckLperfParamFromPipe(const LitePerfParam& input, LitePerfParam* output = nullptr)
{
    int fds[PIPE_NUM_SZ] = {-1, -1};
    if (pipe(fds) != 0) {
        ADD_FAILURE() << "Failed to create pipe.";
        return -1;
    }
    ssize_t written = write(fds[1], &input, sizeof(input));
    close(fds[1]);
    if (written != static_cast<ssize_t>(sizeof(input))) {
        close(fds[0]);
        ADD_FAILURE() << "Failed to write lite perf param.";
        return -1;
    }
    LitePerfParam result{};
    int32_t ret = LitePerfDumper::GetInstance().ReadLperfAndCheck(result, fds[0]);
    close(fds[0]);
    if (output != nullptr) {
        *output = result;
    }
    return ret;
}

/**
 * @tc.name: LitePerfDumper_ReadLperfAndCheck_003
 * @tc.desc: test LitePerfDumper accepts own process pid and tid
 * @tc.type: FUNC
 */
HWTEST_F(LitePerfDumperTest, LitePerfDumper_ReadLperfAndCheck_003, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LitePerfDumper_ReadLperfAndCheck_003: start.";
    LitePerfParam lperf{};
    lperf.pid = getpid();
    lperf.tids[0] = getpid();
    EXPECT_EQ(CheckLperfParamFromPipe(lperf), 0);
    GTEST_LOG_(INFO) << "LitePerfDumper_ReadLperfAndCheck_003: end.";
}

/**
 * @tc.name: LitePerfDumper_ReadLperfAndCheck_004
 * @tc.desc: test LitePerfDumper rejects invalid pid
 * @tc.type: FUNC
 */
HWTEST_F(LitePerfDumperTest, LitePerfDumper_ReadLperfAndCheck_004, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LitePerfDumper_ReadLperfAndCheck_004: start.";
    LitePerfParam lperf{};
    lperf.tids[0] = getpid();
    lperf.pid = 0;
    EXPECT_EQ(CheckLperfParamFromPipe(lperf), -1);
    lperf.pid = -1;
    EXPECT_EQ(CheckLperfParamFromPipe(lperf), -1);
    lperf.pid = 9999999;
    EXPECT_EQ(CheckLperfParamFromPipe(lperf), -1);
    GTEST_LOG_(INFO) << "LitePerfDumper_ReadLperfAndCheck_004: end.";
}

/**
 * @tc.name: LitePerfDumper_ReadLperfAndCheck_005
 * @tc.desc: test LitePerfDumper rejects tid not belonging to pid
 * @tc.type: FUNC
 */
HWTEST_F(LitePerfDumperTest, LitePerfDumper_ReadLperfAndCheck_005, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LitePerfDumper_ReadLperfAndCheck_005: start.";
    LitePerfParam lperf{};
    lperf.pid = getpid();
    lperf.tids[0] = getpid();
    lperf.tids[1] = getpid() + 1;
    LitePerfParam output{};
    EXPECT_EQ(CheckLperfParamFromPipe(lperf, &output), 0);
    EXPECT_EQ(output.tids[0], getpid());
    EXPECT_EQ(output.tids[1], 0);
    lperf.tids[0] = getpid() + 1;
    EXPECT_EQ(CheckLperfParamFromPipe(lperf), -1);
    lperf.tids[0] = 0;
    EXPECT_EQ(CheckLperfParamFromPipe(lperf), -1);
    GTEST_LOG_(INFO) << "LitePerfDumper_ReadLperfAndCheck_005: end.";
}

/**
 * @tc.name: LitePerfDumper_ReadLperfAndCheck_006
 * @tc.desc: test LitePerfDumper rejects target pid with different uid
 * @tc.type: FUNC
 */
HWTEST_F(LitePerfDumperTest, LitePerfDumper_ReadLperfAndCheck_006, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LitePerfDumper_ReadLperfAndCheck_006: start.";
    if (getuid() == 0) {
        pid_t targetPid = fork();
        ASSERT_GE(targetPid, 0);
        if (targetPid == 0) {
            if (setuid(FAULTLOGGERD_UID) != 0) {
                _exit(1);
            }
            sleep(10); // 10 : keep target process alive
            _exit(0);
        }
        usleep(100000); // 100000 : wait target process switch uid
        LitePerfParam lperf{};
        lperf.pid = targetPid;
        lperf.tids[0] = targetPid;
        EXPECT_EQ(CheckLperfParamFromPipe(lperf), -1);
        kill(targetPid, SIGKILL);
        waitpid(targetPid, nullptr, 0);
    }
    GTEST_LOG_(INFO) << "LitePerfDumper_ReadLperfAndCheck_006: end.";
}

/**
 * @tc.name: LitePerfDumperWriteSampleData
 * @tc.desc: test LitePerfDumper writing sample data to fd
 * @tc.type: FUNC
 */
HWTEST_F(LitePerfDumperTest, LitePerfDumper_WriteSampleData_004, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "LitePerfDumper_WriteSampleData_004: start.";
    int fds[2] = {-1, -1};
    ASSERT_EQ(pipe(fds), 0);
    std::string testData = "sample_data_content_for_test";
    LitePerfDumper::GetInstance().WriteSampleData(fds[1], testData);
    close(fds[1]);
    char readBuf[256] = {0};
    ssize_t nread = read(fds[0], readBuf, sizeof(readBuf) - 1);
    ASSERT_EQ(nread, static_cast<ssize_t>(testData.size()));
    ASSERT_EQ(std::string(readBuf, nread), testData);
    close(fds[0]);
    GTEST_LOG_(INFO) << "LitePerfDumper_WriteSampleData_004: end.";
}
}