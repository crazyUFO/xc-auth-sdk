# xc-auth-sdk

XC/TY 共用的 C++17、Win32/x86 授权基础库。提供 Ticket V2 的 Ed25519 验签、
canonical 字段顺序检查、product/PID/device/nonce/时间绑定校验，以及共用的 Named
Pipe 客户端、CSPRNG nonce、续期策略和线程安全授权租约快照。

公共 SDK 不包含产品 UI、XC `MenuMode`、生产私钥或游戏生命周期逻辑。调用方必须在
编译期固定期望产品，并显式传入对应的 32 字节生产公钥。

## 获取依赖

```powershell
git submodule update --init --recursive
```

## CMake 构建与测试

```powershell
cmake -S . -B build -A Win32
cmake --build build --config Debug
ctest --test-dir build -C Debug --output-on-failure
```

依赖固定为仓库中的 Monocypher 与 nlohmann/json submodule commit。测试密钥只存在于
测试进程中，不进入生产静态库。

`test-vectors/ticket-v2.json` 是 Server 与 C++ SDK 共用的 Ticket V2 互操作向量。
协议字段或编码发生版本化变更时，可运行 `node tools/generate-test-vector.mjs` 重新生成并
同步更新两端测试；不得只更新某一端的预期值。

## MSBuild

```powershell
msbuild msbuild/TicketVerifierTests.vcxproj /p:Configuration=Debug /p:Platform=Win32
./build/msbuild/Debug/TicketVerifierTests.exe
```
