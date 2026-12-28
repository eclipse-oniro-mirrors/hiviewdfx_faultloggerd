/*
 * Copyright (c) 2021-2023 Huawei Device Co., Ltd.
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

#include "dfx_elf.h"
#include "dfx_maps.h"
#include <atomic>
#include <gtest/gtest.h>
#include <memory>
#include <sys/types.h>
#include <thread>
#include <vector>

#include <sys/wait.h>
#include "dfx_mmap.h"
#include "elf_craft_builder.h"
#include "file_util.h"

using namespace OHOS::HiviewDFX;
using namespace std;
using namespace testing::ext;

namespace OHOS {
namespace HiviewDFX {
namespace {
const string INVALID_MAP_NAME = "/system/lib64/init/libinit_context111.z.so";
const string ADLT_MAP_NAME = "/system/lib/libadlt_app.so";
const string ARK_HAP_MAP_NAME = "/system/app/SceneBoard/SceneBoard.hap";
const string ARK_HAP_MAP_NAME_HSP = "/system/app/SceneBoard/pcmode.hsp";
const string ARK_HAP_MAP_NAME_HQF = "/system/app/test/test.hqf";
const string ARK_HAP_MAP_NAME_ANON = "[anon:ArkTS Code:/system/etc/abc/arkui/node.abc]";
const string ARK_HAP_MAP_NAME_ABC = "/system/etc/abc/arkui/node.abc";
const string ARK_CODE_MAP_NAME = "[anon:ArkTS Code:libdialog.z.so/Dialog.js]";
#ifdef __arm__
const string MAPS_FILE = "/data/test/resource/testdata/testmaps_32";
const string VALID_MAP_NAME = "/system/lib/init/libinit_context.z.so";
const string VALID_MAP_ITEM = "f6d83000-f6d84000 r--p 00001000 b3:07 1892 /system/lib/init/libinit_context.z.so";
const string INVALID_MAP_ITEM = "f6d83000-f6d84000 r--p 00001000 b3:07 1892 /system/lib/init/libinit_context111.z.so";
const string VDSO_MAP_ITEM = "f7c21000-f7c22000 r-xp 00000000 00:00 0                                  [vdso]";
#define ADLT_MAP_LOAD_BASE 0xa0400000
#else
const string MAPS_FILE = "/data/test/resource/testdata/testmaps_64";
const string VALID_MAP_NAME = "/system/lib64/init/libinit_context.z.so";
const string VALID_MAP_ITEM = "7f0ab40000-7f0ab41000 r--p 00000000 b3:07 1882 /system/lib64/init/libinit_context.z.so";
const string INVALID_MAP_ITEM = "7f0ab40000-7f0ab41000 r--p 00000000 b3:07 1882 \
    /system/lib64/init/libinit_context111.z.so";
const string VDSO_MAP_ITEM = "7f8b9df000-7f8b9e0000 r-xp 00000000 00:00 0                              [vdso]";
#define ADLT_MAP_LOAD_BASE 0x5aa0400000
#endif
}

class MapsTest : public testing::Test {
public:
    void SetUp() override { maps_ = DfxMaps::Create(getpid(), MAPS_FILE); }

public:
    std::shared_ptr<DfxMaps> maps_;
};

namespace {

/**
 * @tc.name: FindMapByAddrTest001
 * @tc.desc: test FindMapByAddr functions
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, FindMapByAddrTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "FindMapByAddrTest001: start.";
    maps_->Sort(true);
#ifdef __arm__
    uintptr_t validAddr = 0xf6d80000;
#else
    uintptr_t validAddr = 0x7f8b8f3001;
#endif
    const uintptr_t invalidAddr = 0xffffffff;
    std::shared_ptr<DfxMap> map = nullptr;
    EXPECT_EQ(true, maps_->FindMapByAddr(validAddr, map));
    EXPECT_EQ(false, maps_->FindMapByAddr(invalidAddr, map));
    GTEST_LOG_(INFO) << "FindMapByAddrTest001: end.";
}

/**
 * @tc.name: FindMapByFileInfoTest001
 * @tc.desc: test FindMapByFileInfo functions
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, FindMapByFileInfoTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "FindMapByFileInfoTest001: start.";
    std::shared_ptr<DfxMap> map = nullptr;
    EXPECT_EQ(true, maps_->FindMapByFileInfo(VALID_MAP_NAME, 0, map));
    EXPECT_EQ(false, maps_->FindMapByFileInfo(INVALID_MAP_NAME, 0, map));
    const uint64_t invalidOffset = 0xffffffff;
    EXPECT_EQ(false, maps_->FindMapByFileInfo(VALID_MAP_NAME, invalidOffset, map));
    EXPECT_EQ(false, maps_->FindMapByFileInfo(INVALID_MAP_NAME, invalidOffset, map));
    GTEST_LOG_(INFO) << "FindMapByFileInfoTest001: end.";
}

/**
 * @tc.name: FindMapsByNameTest001
 * @tc.desc: test FindMapsByName functions
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, FindMapsByNameTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "FindMapsByNameTest001: start.";
    std::vector<std::shared_ptr<DfxMap>> mapsV;
    EXPECT_EQ(true, maps_->FindMapsByName(VALID_MAP_NAME, mapsV));
    mapsV.clear();
    EXPECT_EQ(false, maps_->FindMapsByName(INVALID_MAP_NAME, mapsV));
    GTEST_LOG_(INFO) << "FindMapsByNameTest001: end.";
}

/**
 * @tc.name: IsArkNameTest001
 * @tc.desc: test IsArkExecutable functions
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, IsArkNameTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "IsArkNameTest001: start.";
    std::shared_ptr<DfxMap> map = nullptr;
    map = std::make_shared<DfxMap>(0, 0, 0, "1", "anon:ArkTS Code");
    EXPECT_EQ(false, map->IsArkExecutable());
    map = std::make_shared<DfxMap>(0, 0, 0, "1", "/dev/zero");
    EXPECT_EQ(false, map->IsArkExecutable());
    map = std::make_shared<DfxMap>(0, 0, 0, 4, "[anon:ArkTS Code]");
    EXPECT_EQ(true, map->IsArkExecutable());
    GTEST_LOG_(INFO) << "IsArkNameTest001: end.";
}

/**
 * @tc.name: IsJsvmNameTest001
 * @tc.desc: test IsJsvmExecutable function
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, IsJsvmNameTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "IsArkNameTest001: start.";
    std::shared_ptr<DfxMap> map = nullptr;
    map = std::make_shared<DfxMap>(0, 0, 0, "1", "");
    EXPECT_FALSE(map->IsJsvmExecutable());
    map = std::make_shared<DfxMap>(0, 0, 0, "1", "[anon:JSVM_JIT]");
    EXPECT_TRUE(map->IsJsvmExecutable());
    map = std::make_shared<DfxMap>(0, 0, 0, PROT_EXEC, "libv8_shared.so");
    EXPECT_TRUE(map->IsJsvmExecutable());
    map = std::make_shared<DfxMap>(0, 0, 0, PROT_READ, "libv8_shared.so");
    EXPECT_FALSE(map->IsJsvmExecutable());
    GTEST_LOG_(INFO) << "IsArkNameTest001: end.";
}

/**
 * @tc.name: GetRelPcTest
 * @tc.desc: test getRelPc no elf
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, GetRelPcTest, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "GetRelPcTest: start.";
#ifdef __arm__
    uint64_t pc = 0xf6d83001;
    const uint64_t invalidOffset = 0x1001;
#else
    uint64_t pc = 0x7f0ab40016;
    const uint64_t invalidOffset = 0x16;
#endif
    shared_ptr<DfxMap> map = DfxMap::Create(INVALID_MAP_ITEM);
    EXPECT_EQ(true, ((map->GetElf() == nullptr) && (map->GetRelPc(pc) == invalidOffset)));
    EXPECT_EQ(map->FileOffsetFromAddr(0), static_cast<uint64_t>(0));
    map->ReleaseElf();
    GTEST_LOG_(INFO) << "GetRelPcTest: end.";
}

/**
 * @tc.name: ToStringTest
 * @tc.desc: test ToString
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, ToStringTest, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "ToStringTest: start.";
    shared_ptr<DfxMap> map = DfxMap::Create(VALID_MAP_ITEM);
    GTEST_LOG_(INFO) << map->ToString();
    EXPECT_EQ(true, sizeof(map->ToString()) != 0);
    GTEST_LOG_(INFO) << "ToStringTest: end.";
}

/**
 * @tc.name: CreateMapsTest
 * @tc.desc: test create maps by pid
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, CreateMapsTest, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "CreateMapsTest: start.";
    std::shared_ptr<DfxMaps> dfxMaps = DfxMaps::Create(getpid());
    ASSERT_TRUE(dfxMaps != nullptr);
    auto maps = dfxMaps->GetMaps();
    for (auto map : maps) {
        std::cout << map->ToString();
    }
    GTEST_LOG_(INFO) << "CreateMapsTest: end.";
}

/**
 * @tc.name: AdltMapLoadBaseTest
 * @tc.desc: test adlt map loadbase
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, AdltMapLoadBaseTest, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "AdltMapLoadBaseTest: start.";
    std::vector<std::shared_ptr<DfxMap>> mapsV;
    EXPECT_EQ(true, maps_->FindMapsByName(ADLT_MAP_NAME, mapsV));
    for (auto map : mapsV) {
        EXPECT_EQ(ADLT_MAP_LOAD_BASE, map->GetAdltLoadBase());
    }
    GTEST_LOG_(INFO) << "invalid pid or path test.";
    std::string invalidPath = "";
    ASSERT_TRUE(DfxMaps::Create(-1, invalidPath) == nullptr);
    ASSERT_TRUE(DfxMaps::Create(getpid(), invalidPath) == nullptr);
    invalidPath = "/data/xxxx";
    ASSERT_TRUE(DfxMaps::Create(getpid(), invalidPath) == nullptr);
    GTEST_LOG_(INFO) << "AdltMapLoadBaseTest: end.";
}

/**
 * @tc.name: AdltMapIndexTest
 * @tc.desc: test adlt map index
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, AdltMapIndexTest, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "AdltMapIndexTest: start.";
    std::vector<std::shared_ptr<DfxMap>> mapsV;
    ASSERT_TRUE(maps_->adltMapIndex_ >= 0);
    ASSERT_TRUE(maps_->adltMapIndex_ < maps_->maps_.size());
    EXPECT_EQ(true, maps_->FindMapsByName(ADLT_MAP_NAME, mapsV));
    for (auto map : mapsV) {
        EXPECT_EQ(maps_->adltMapIndex_, maps_->FindMapIndexByAddr(map->begin));
    }

    GTEST_LOG_(INFO) << "AdltMapIndexTest: end.";
}

/**
 * @tc.name: GetStackRangeTest
 * @tc.desc: test GetStackRange
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, GetStackRangeTest, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "GetStackRangeTest: start.";
    uintptr_t bottom, top;
    ASSERT_TRUE(maps_->GetStackRange(bottom, top));
#ifdef __arm__
    EXPECT_EQ(bottom, 0xff860000);
    EXPECT_EQ(top, 0xff881000);
#else
    EXPECT_EQ(bottom, 0x7fe37db000);
    EXPECT_EQ(top, 0x7fe37fc000);
#endif
    GTEST_LOG_(INFO) << "GetStackRangeTest: end.";
}

/**
 * @tc.name: IsArkExecutedMapTest
 * @tc.desc: test IsArkExecutedMap
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, IsArkExecutedMapTest, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "IsArkExecutedMapTest: start.";
    uintptr_t addr;
#ifdef __arm__
    addr = 0xffff2001;
#else
    addr = 0x7fe37fd001;
#endif
    ASSERT_TRUE(maps_->IsArkExecutedMap(addr));
#ifdef __arm__
    addr = 0xffff1001;
#else
    addr = 0x7fe37fc001;
#endif
    ASSERT_FALSE(maps_->IsArkExecutedMap(addr));
    addr = 0x0;
    ASSERT_FALSE(maps_->IsArkExecutedMap(addr));
    maps_->Sort(false);
    GTEST_LOG_(INFO) << "IsArkExecutedMapTest: end.";
}

/**
 * @tc.name: IsVdsoMapTest
 * @tc.desc: test IsVdsoMap
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, IsVdsoMapTest, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "IsVdsoMapTest: start.";
    shared_ptr<DfxMap> map = DfxMap::Create(VDSO_MAP_ITEM);
    ASSERT_TRUE(map->IsVdsoMap());
    GTEST_LOG_(INFO) << "IsVdsoMapTest: end.";
}

/**
 * @tc.name: IsLegalMapItemTest
 * @tc.desc: test IsLegalMapItem, IsArkHapMapItem, IsArkCodeMapItem
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, IsLegalMapItemTest, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "IsLegalMapItemTest: start.";
    ASSERT_TRUE(DfxMaps::IsArkHapMapItem(ARK_HAP_MAP_NAME));
    ASSERT_TRUE(DfxMaps::IsArkHapMapItem(ARK_HAP_MAP_NAME_HSP));
    ASSERT_TRUE(DfxMaps::IsArkHapMapItem(ARK_HAP_MAP_NAME_HQF));
    ASSERT_TRUE(DfxMaps::IsArkHapMapItem(ARK_HAP_MAP_NAME_ANON));
    ASSERT_TRUE(DfxMaps::IsArkHapMapItem(ARK_HAP_MAP_NAME_ABC));
    ASSERT_TRUE(DfxMaps::IsArkCodeMapItem(ARK_CODE_MAP_NAME));
    ASSERT_TRUE(DfxMaps::IsLegalMapItem(ARK_CODE_MAP_NAME));
    ASSERT_TRUE(DfxMaps::IsLegalMapItem("[anon:JSVM_JIT]"));
    ASSERT_TRUE(DfxMaps::IsLegalMapItem("[anon:ARKWEB_JIT]"));
    ASSERT_TRUE(DfxMaps::IsLegalMapItem("[anon:v8]"));
    ASSERT_TRUE(DfxMaps::IsLegalMapItem("[anon:JS_V8]"));
    GTEST_LOG_(INFO) << "IsLegalMapItemTest: end.";
}

/**
 * @tc.name: IsArkWebJsExecutableTest001
 * @tc.desc: test IsArkWebJsExecutable function with [anon:v8] map
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, IsArkWebJsExecutableTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "IsArkWebJsExecutableTest001: start.";
    std::shared_ptr<DfxMap> map = nullptr;
    map = std::make_shared<DfxMap>(0, 0, 0, "1", "");
    EXPECT_FALSE(map->IsArkWebJsExecutable());
    map = std::make_shared<DfxMap>(0, 0, 0, "1", "[anon:v8]");
    EXPECT_FALSE(map->IsArkWebJsExecutable());
    map = std::make_shared<DfxMap>(0, 0, 0, PROT_EXEC, "[anon:v8]");
    EXPECT_TRUE(map->IsArkWebJsExecutable());
    GTEST_LOG_(INFO) << "IsArkWebJsExecutableTest001: end.";
}

/**
 * @tc.name: IsArkWebJsExecutableTest002
 * @tc.desc: test IsArkWebJsExecutable function with [anon:JS_V8] map
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, IsArkWebJsExecutableTest002, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "IsArkWebJsExecutableTest002: start.";
    std::shared_ptr<DfxMap> map = nullptr;
    map = std::make_shared<DfxMap>(0, 0, 0, "1", "[anon:JS_V8]");
    EXPECT_FALSE(map->IsArkWebJsExecutable());
    map = std::make_shared<DfxMap>(0, 0, 0, PROT_EXEC, "[anon:JS_V8]");
    EXPECT_TRUE(map->IsArkWebJsExecutable());
    GTEST_LOG_(INFO) << "IsArkWebJsExecutableTest002: end.";
}

/**
 * @tc.name: IsArkWebJsExecutableTest003
 * @tc.desc: test IsArkWebJsExecutable function with non-executable map
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, IsArkWebJsExecutableTest003, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "IsArkWebJsExecutableTest003: start.";
    std::shared_ptr<DfxMap> map = nullptr;
    map = std::make_shared<DfxMap>(0, 0, 0, PROT_READ, "[anon:v8]");
    EXPECT_FALSE(map->IsArkWebJsExecutable());
    map = std::make_shared<DfxMap>(0, 0, 0, PROT_WRITE, "[anon:JS_V8]");
    EXPECT_FALSE(map->IsArkWebJsExecutable());
    map = std::make_shared<DfxMap>(0, 0, 0, PROT_READ | PROT_WRITE, "[anon:v8]");
    EXPECT_FALSE(map->IsArkWebJsExecutable());
    GTEST_LOG_(INFO) << "IsArkWebJsExecutableTest003: end.";
}

/**
 * @tc.name: IsArkWebJsExecutableTest004
 * @tc.desc: test IsArkWebJsExecutable function with invalid map names
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, IsArkWebJsExecutableTest004, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "IsArkWebJsExecutableTest004: start.";
    std::shared_ptr<DfxMap> map = nullptr;
    map = std::make_shared<DfxMap>(0, 0, 0, PROT_EXEC, "[anon:JSVM_JIT]");
    EXPECT_FALSE(map->IsArkWebJsExecutable());
    map = std::make_shared<DfxMap>(0, 0, 0, PROT_EXEC, "[anon:ARKWEB_JIT]");
    EXPECT_FALSE(map->IsArkWebJsExecutable());
    map = std::make_shared<DfxMap>(0, 0, 0, PROT_EXEC, "libv8_shared.so");
    EXPECT_FALSE(map->IsArkWebJsExecutable());
    map = std::make_shared<DfxMap>(0, 0, 0, PROT_EXEC, "[anon:ArkTS Code]");
    EXPECT_FALSE(map->IsArkWebJsExecutable());
    GTEST_LOG_(INFO) << "IsArkWebJsExecutableTest004: end.";
}

/**
 * @tc.name: CreateByBuffer001
 * @tc.desc: test create by buffer
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, CreateByBuffer001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "CreateByBuffer001: start.";
    std::string mapsPath = "/proc/self/maps";
    std::string content;
    std::string bundleName = "root";
    EXPECT_TRUE(DfxMaps::CreateByBuffer(bundleName, content) == nullptr);
    LoadStringFromFile(mapsPath, content);
    EXPECT_TRUE(DfxMaps::CreateByBuffer(bundleName, content) != nullptr);
    GTEST_LOG_(INFO) << "CreateByBuffer001: end.";
}

/**
 * @tc.name: CreateByBuffer002
 * @tc.desc: test create by buffer common hap
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, CreateByBuffer002, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "CreateByBuffer002: start.";
    std::string content =  "7ef9f8b000-7efa1f1000 r--s 038ca000 1ff:02 62203520                      "
                            "/system/app/SceneBoard/SceneBoard.hap\nOpenFiles:\n"
                            "0->/dev/null native object of unknown type 0\n"
                            "1->/dev/null native object of unknown type 0\n"
                            "2->/dev/null native object of unknown type 0\n"
                            "3->socket:[1293] native object of unknown type 218115328\n"
                            "4->anon_inode:[eventpoll] FILE* 4\n"
                            "5->socket:[1295] native object of unknown type 0\n";
    std::string bundleName = "root";
    EXPECT_TRUE(DfxMaps::CreateByBuffer(bundleName, content) != nullptr);
    EXPECT_FALSE(DfxMaps::IsArkWebProc());
    GTEST_LOG_(INFO) << "CreateByBuffer002: end.";
}

/**
 * @tc.name: CreateByBuffer003
 * @tc.desc: test create by buffer contain arkweb
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, CreateByBuffer003, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "CreateByBuffer003: start.";
    std::string content =  "5a0f486000-5a10373000 r--p 00000000 "
                           "/data/app/el1/bundle/public/com.hmos.arkweb/libs/arm64/libarkweb_engine.so\n"
                            "5a19631000-5a19e87000 r--p 00000000 "
                            "/data/service/el1/public/for-all-app/shared_relro/libwebviewchromium64.relro\n";
    std::string bundleName = "root";
    EXPECT_TRUE(DfxMaps::CreateByBuffer(bundleName, content) == nullptr);
    EXPECT_FALSE(DfxMaps::IsArkWebProc());

    content = "5a0f486000-5a10373000 r--p 00000000 104:4f 8320                          "
              "/data/storage/el1/bundle/arkwebcore/libs/arm64/libarkweb_engine.so\n"
              "5a3e1b7000-5a3e1c6000 rw-p 00174000 104:4f 8321         ss                 "
              "/data/storage/el1/bundle/arkwebcore/libs/arm64/libarkweb_render.so\n";

    EXPECT_TRUE(DfxMaps::CreateByBuffer(bundleName, content) != nullptr);
    EXPECT_TRUE(DfxMaps::IsArkWebProc());
    GTEST_LOG_(INFO) << "CreateByBuffer003: end.";
}

/**
 * @tc.name: MapParseTest001
 * @tc.desc: test parse map by string.
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, MapParseTest001, TestSize.Level2)
{
    DfxMap dfxMap;
    ASSERT_FALSE(dfxMap.Parse(nullptr, 0));
    constexpr auto testCase1 = "\t 7A0ab40000 ";
    ASSERT_FALSE(dfxMap.Parse(testCase1, strlen(testCase1)));
    constexpr size_t maxTestSize = 1024 * 4;
    constexpr size_t normalTestSize = 1024 / 2;
    ASSERT_FALSE(dfxMap.Parse(testCase1, maxTestSize));
    ASSERT_FALSE(dfxMap.Parse(testCase1, normalTestSize));
    constexpr auto testCase2 = "7f0ab40000*";
    ASSERT_FALSE(dfxMap.Parse(testCase2, strlen(testCase2)));
    constexpr auto testCase3 = "7f0ab40000-";
    ASSERT_FALSE(dfxMap.Parse(testCase3, strlen(testCase3)));
    constexpr auto testCase4 = "7f0ab40000-7f0ab41000";
    ASSERT_FALSE(dfxMap.Parse(testCase4, strlen(testCase4)));
    ASSERT_FALSE(dfxMap.Parse(testCase4, normalTestSize));
    constexpr auto testCase5 = "7f0ab40000-7f0ab41000 r---p";
    ASSERT_FALSE(dfxMap.Parse(testCase5, strlen(testCase5)));
    constexpr auto testCase6 = "7f0ab40000-7f0ab41000 ra-p\t";
    ASSERT_FALSE(dfxMap.Parse(testCase6, strlen(testCase6)));
    constexpr auto testCase7 = "7f0ab40000-7f0ab41000 r--p ";
    ASSERT_FALSE(dfxMap.Parse(testCase7, strlen(testCase7)));
    constexpr auto testCase8 = "7f0ab40000-7f0ab41000 r--p 00000b37";
    ASSERT_FALSE(dfxMap.Parse(testCase8, strlen(testCase8)));
    constexpr auto testCase9 = "7f0ab40000-7f0ab41000 r--p 00000b37 b3";
    ASSERT_FALSE(dfxMap.Parse(testCase9, strlen(testCase9)));
    constexpr auto testCase10 = "7f0ab40000-7f0ab41000 r--p 00000b37 b3-";
    ASSERT_FALSE(dfxMap.Parse(testCase10, strlen(testCase10)));
    constexpr auto testCase11 = "7f0ab40000-7f0ab41000 r--p 00000b37 b3:";
    ASSERT_TRUE(dfxMap.Parse(testCase11, strlen(testCase11)));
    constexpr auto testCase12 = "7f0ab40000-7f0ab41000 r--p 00000b37 b3:07 ";
    ASSERT_TRUE(dfxMap.Parse(testCase12, strlen(testCase12)));
    constexpr auto testCase13 = "7f0ab40000-7f0ab41000 r--p 00000b37 b3:07 a";
    ASSERT_TRUE(dfxMap.Parse(testCase13, strlen(testCase13)));
    constexpr auto testCase14 = "7f0ab40000-7f0ab41000 r--p 00000b37 b3:07 1882";
    ASSERT_TRUE(dfxMap.Parse(testCase14, strlen(testCase14)));
    constexpr auto testCase15 = "7f0ab40000-7f0ab41000 r--p 00000b37 b3:07 1882 /system/lib64/init/test.z.so";
    ASSERT_TRUE(dfxMap.Parse(testCase15, strlen(testCase15)));
    ASSERT_EQ(dfxMap.begin, 0x7f0ab40000);
    ASSERT_EQ(dfxMap.end, 0x7f0ab41000);
    ASSERT_EQ(dfxMap.perms, "r--p");
    ASSERT_EQ(dfxMap.offset, 0xb37);
    ASSERT_EQ(dfxMap.major, 0xb3);
    ASSERT_EQ(dfxMap.minor, 0x07);
    ASSERT_EQ(dfxMap.inode, 1882);
    ASSERT_EQ(dfxMap.name, "/system/lib64/init/test.z.so");
}

/**
 * @tc.name: IsStaticArkExecutableConcurrentTest001
 * @tc.desc: test IsStaticArkExecutable under multi-threaded concurrent invocation
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, IsStaticArkExecutableConcurrentTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "IsStaticArkExecutableConcurrentTest001: start.";

    constexpr int threadNum = 8;
    constexpr int iterPerThread = 100;
    std::vector<std::thread> threads;
    std::atomic<int> falseCount{0};
    std::atomic<int> trueCount{0};

    for (int i = 0; i < threadNum; ++i) {
        threads.emplace_back([&]() {
            auto arkMap = std::make_shared<DfxMap>(0x1000, 0x2000, 0, PROT_EXEC,
                "/system/lib64/libarkruntime.so");
            for (int j = 0; j < iterPerThread; ++j) {
                bool r = arkMap->IsStaticArkExecutable();
                r ? trueCount.fetch_add(1, std::memory_order_relaxed)
                  : falseCount.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }
    for (auto& t : threads) {
        t.join();
    }
    // Map name does not end with libarkinterpreter.so, all calls return false.
    EXPECT_EQ(trueCount.load(), 0);
    EXPECT_EQ(falseCount.load(), threadNum * iterPerThread);

    GTEST_LOG_(INFO) << "IsStaticArkExecutableConcurrentTest001: end.";
}

/**
 * @tc.name: IsStaticArkExecutableTest001
 * @tc.desc: test IsStaticArkExecutable with various conditions
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, IsStaticArkExecutableTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "IsStaticArkExecutableTest001: start.";

    auto emptyNameMap = std::make_shared<DfxMap>(0, 0x1000, 0, PROT_EXEC, "");
    EXPECT_FALSE(emptyNameMap->IsStaticArkExecutable());

    auto nonArkMap = std::make_shared<DfxMap>(0, 0x1000, 0, PROT_EXEC, "/system/lib64/libtest.so");
    EXPECT_FALSE(nonArkMap->IsStaticArkExecutable());

    auto nonExecMap = std::make_shared<DfxMap>(0, 0x1000, 0, PROT_READ, "libarkruntime.so");
    EXPECT_FALSE(nonExecMap->IsStaticArkExecutable());

    auto arkMap = std::make_shared<DfxMap>(0x1000, 0x2000, 0, PROT_EXEC, "/system/lib64/libarkruntime.so");
    EXPECT_FALSE(arkMap->IsStaticArkExecutable());

    auto interpreterMap = std::make_shared<DfxMap>(0x1000, 0x2000, 0, PROT_EXEC,
        "/system/lib64/libarkinterpreter.so");
    EXPECT_TRUE(interpreterMap->IsStaticArkExecutable());

    GTEST_LOG_(INFO) << "IsStaticArkExecutableTest001: end.";
}

/**
 * @tc.name: FormatMapNameContainerTest001
 * @tc.desc: test FormatMapName container and sandbox prefixes
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, FormatMapNameContainerTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "FormatMapNameContainerTest001: start.";
    // self pid is never formatted
    std::string selfName = "/data/storage/el1/bundle/libs/arm64/libself.so";
    DfxMap::FormatMapName(getpid(), selfName, true);
    EXPECT_EQ(selfName, "/data/storage/el1/bundle/libs/arm64/libself.so");

    const pid_t remotePid = 1234; // 1234 : fake remote pid
    // non absolute path and /proc path are left untouched
    std::string anonName = "[anon:ArkTS Code]";
    DfxMap::FormatMapName(remotePid, anonName, true);
    EXPECT_EQ(anonName, "[anon:ArkTS Code]");
    std::string procName = "/proc/self/maps";
    DfxMap::FormatMapName(remotePid, procName, true);
    EXPECT_EQ(procName, "/proc/self/maps");

    // container: every absolute path gets the /proc/<pid>/root prefix
    std::string containerName = "/data/app/libtest.so";
    DfxMap::FormatMapName(remotePid, containerName, true);
    EXPECT_EQ(containerName, "/proc/1234/root/data/app/libtest.so");

    // non container: only the sandbox path prefix is expanded
    std::string sandboxName = "/data/storage/el1/bundle/entry/libs/arm64/libtest.so";
    DfxMap::FormatMapName(remotePid, sandboxName, false);
    EXPECT_EQ(sandboxName, "/proc/1234/root/data/storage/el1/bundle/entry/libs/arm64/libtest.so");
    std::string plainName = "/data/app/libtest.so";
    DfxMap::FormatMapName(remotePid, plainName, false);
    EXPECT_EQ(plainName, "/data/app/libtest.so");
    GTEST_LOG_(INFO) << "FormatMapNameContainerTest001: end.";
}

/**
 * @tc.name: UnFormatMapNameTest001
 * @tc.desc: test UnFormatMapName strips the /proc/<pid>/root prefix
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, UnFormatMapNameTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "UnFormatMapNameTest001: start.";
    EXPECT_EQ(DfxMap::UnFormatMapName("/proc/1234/root/data/storage/el1/bundle/libtest.so"),
        "/data/storage/el1/bundle/libtest.so");
    EXPECT_EQ(DfxMap::UnFormatMapName("/system/lib/libtest.so"), "/system/lib/libtest.so");
    EXPECT_EQ(DfxMap::UnFormatMapName("/proc/self/status"), "/proc/self/status");
    EXPECT_EQ(DfxMap::UnFormatMapName(""), "");
    GTEST_LOG_(INFO) << "UnFormatMapNameTest001: end.";
}

/**
 * @tc.name: IsVdsoMapTest001
 * @tc.desc: test IsVdsoMap accepts suffixed shmm/vdso names on executable maps
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, IsVdsoMapTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "IsVdsoMapTest001: start.";
    auto plainVdso = std::make_shared<DfxMap>(0, 0x1000, 0, PROT_EXEC, "[vdso]");
    EXPECT_TRUE(plainVdso->IsVdsoMap());
    auto suffixedVdso = std::make_shared<DfxMap>(0, 0x1000, 0, PROT_EXEC, "name_prefix_[vdso]");
    EXPECT_TRUE(suffixedVdso->IsVdsoMap());
    auto suffixedShmm = std::make_shared<DfxMap>(0, 0x1000, 0, PROT_EXEC, "name_prefix_[shmm]");
    EXPECT_TRUE(suffixedShmm->IsVdsoMap());
    auto nonExecVdso = std::make_shared<DfxMap>(0, 0x1000, 0, PROT_READ, "[vdso]");
    EXPECT_FALSE(nonExecVdso->IsVdsoMap());
    auto plainLib = std::make_shared<DfxMap>(0, 0x1000, 0, PROT_EXEC, "/system/lib/libtest.so");
    EXPECT_FALSE(plainLib->IsVdsoMap());
    auto bareName = std::make_shared<DfxMap>(0, 0x1000, 0, PROT_EXEC, "vdso");
    EXPECT_FALSE(bareName->IsVdsoMap());
    GTEST_LOG_(INFO) << "IsVdsoMapTest001: end.";
}

/**
 * @tc.name: GetElfNameApkHapTest001
 * @tc.desc: test GetElfName keeps the container name when the inner elf has no name
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, GetElfNameApkHapTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "GetElfNameApkHapTest001: start.";
    CraftedElfOptions opt;
    opt.withText = true;
    auto image = ElfCraftBuilder::Build(opt);
    auto mmap = std::make_shared<DfxMmap>();
    ASSERT_TRUE(mmap->Init(std::move(image)));
    auto craftedElf = std::make_shared<DfxElf>(mmap);
    ASSERT_TRUE(craftedElf->IsValid());
    EXPECT_TRUE(craftedElf->GetElfName().empty()); // crafted elf has no soname

    auto hapMap = std::make_shared<DfxMap>(0x7000000, 0x7001000, 0, PROT_READ, "/data/app/el1/bundle/test.hap");
    hapMap->elf = craftedElf;
    EXPECT_EQ(hapMap->GetElfName(), "/data/app/el1/bundle/test.hap");

    auto apkMap = std::make_shared<DfxMap>(0x7001000, 0x7002000, 0, PROT_READ, "/data/app/el1/bundle/test.apk");
    apkMap->elf = craftedElf;
    EXPECT_EQ(apkMap->GetElfName(), "/data/app/el1/bundle/test.apk");

    auto emptyMap = std::make_shared<DfxMap>(0x7002000, 0x7003000, 0, PROT_READ, "");
    EXPECT_EQ(emptyMap->GetElfName(), "");

    auto noElfMap = std::make_shared<DfxMap>(0x7003000, 0x7004000, 0, PROT_READ, "/data/app/el1/bundle/none.hap");
    noElfMap->elf = nullptr;
    // no readable file behind this map: GetElf fails and the name is kept as is
    EXPECT_EQ(noElfMap->GetElfName(), "/data/app/el1/bundle/none.hap");
    GTEST_LOG_(INFO) << "GetElfNameApkHapTest001: end.";
}

/**
 * @tc.name: GetElfNameHspTest001
 * @tc.desc: test GetElfName appends the inner elf name for hsp
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, GetElfNameHspTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "GetElfNameHspTest001: start.";
    CraftedElfOptions opt;
    opt.withText = true;
    opt.withSoname = true;
    auto image = ElfCraftBuilder::Build(opt);
    auto mmap = std::make_shared<DfxMmap>();
    ASSERT_TRUE(mmap->Init(std::move(image)));
    auto craftedElf = std::make_shared<DfxElf>(mmap);
    ASSERT_TRUE(craftedElf->IsValid());
    EXPECT_EQ(craftedElf->GetElfName(), "libcrafted.z.so");

    auto hspMap = std::make_shared<DfxMap>(0x7000000, 0x7001000, 0, PROT_READ, "/data/app/el1/bundle/test.hsp");
    hspMap->elf = craftedElf;
    EXPECT_EQ(hspMap->GetElfName(), "/data/app/el1/bundle/test.hsp!libcrafted.z.so");
    GTEST_LOG_(INFO) << "GetElfNameHspTest001: end.";
}

/**
 * @tc.name: IsLegalMapItemMemfdTest001
 * @tc.desc: test IsLegalMapItem accepts memfd names and rejects special files
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, IsLegalMapItemMemfdTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "IsLegalMapItemMemfdTest001: start.";
    EXPECT_TRUE(DfxMaps::IsLegalMapItem("/memfd:jit-zygote-cache (deleted)"));
    EXPECT_TRUE(DfxMaps::IsLegalMapItem("/system/lib/x[vdso]"));
    EXPECT_TRUE(DfxMaps::IsLegalMapItem("libplainname.so"));
    EXPECT_FALSE(DfxMaps::IsLegalMapItem(""));
    EXPECT_FALSE(DfxMaps::IsLegalMapItem("/dev/dri/renderD0"));
    EXPECT_FALSE(DfxMaps::IsLegalMapItem("/system/fonts/font.ttf"));
    GTEST_LOG_(INFO) << "IsLegalMapItemMemfdTest001: end.";
}

/**
 * @tc.name: ContainerMapsCreateTest001
 * @tc.desc: test the container maps creation prefixes names with /proc/<pid>/root
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, ContainerMapsCreateTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "ContainerMapsCreateTest001: start.";
    int fds[2];
    ASSERT_EQ(pipe(fds), 0);
    pid_t child = fork();
    if (child == 0) {
        close(fds[1]);
        char c;
        while (read(fds[0], &c, sizeof(c)) < 0 && errno == EINTR) {
        }
        _exit(0);
    }
    close(fds[0]);

    auto containerMaps = DfxMaps::Create(child, true, true, true);
    ASSERT_NE(containerMaps, nullptr);
    bool hasPrefix = false;
    for (const auto& map : containerMaps->GetMaps()) {
        if (map != nullptr && !map->name.empty() && map->name[0] == '/' &&
            DfxMap::UnFormatMapName(map->name) != map->name) {
            hasPrefix = true;
            break;
        }
    }
    EXPECT_TRUE(hasPrefix);

    auto plainMaps = DfxMaps::Create(child, true, true);
    ASSERT_NE(plainMaps, nullptr);
    for (const auto& map : plainMaps->GetMaps()) {
        if (map != nullptr && !map->name.empty()) {
            EXPECT_EQ(map->name.find("/proc/"), std::string::npos);
        }
    }

    close(fds[1]);
    int status = 0;
    waitpid(child, &status, 0);
    GTEST_LOG_(INFO) << "ContainerMapsCreateTest001: end.";
}

/**
 * @tc.name: DfxMapValueCompareTest001
 * @tc.desc: test DfxMap ValueLessThen and ValueLessEqual
 * @tc.type: FUNC
 */
HWTEST_F(MapsTest, DfxMapValueCompareTest001, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "DfxMapValueCompareTest001: start.";
    DfxMap map(0x1000, 0x2000, 0, "r-xp", "libtest.so");
    EXPECT_TRUE(DfxMap::ValueLessThen(0x0fff, map));
    EXPECT_FALSE(DfxMap::ValueLessThen(0x1000, map));
    EXPECT_FALSE(DfxMap::ValueLessThen(0x1001, map));
    EXPECT_TRUE(DfxMap::ValueLessEqual(0x1000, map));
    EXPECT_FALSE(DfxMap::ValueLessEqual(0x1001, map));
    GTEST_LOG_(INFO) << "DfxMapValueCompareTest001: end.";
}
}
} // namespace HiviewDFX
} // namespace OHOS
