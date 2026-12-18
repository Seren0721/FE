# FE Decompiler (`crates/decompiler`) 设计与实现文档

## 1. 设计目标与反 JADX 痛点架构

传统 `jadx` 在大 APK 上常发生 4–8 GiB JVM 堆膨胀与 OOM，根本原因在于全包对象图常驻堆内。
FE 反编译引擎采用 **Tier 2 按需懒反编译 + 局部连续 Arena + 复杂度熔断** 架构：

1. **绝不全量预反编译**：只对调用方（CLI / MCP / GUI）请求的具体类或单个方法执行反编译，反编译结果按 `(class_id, engine_version)` 缓存至 `workspace-db` 的 `decompile_cache` 表。
2. **单方法连续 Arena（`IrArena`）**：每个方法分配独立连续 `Vec<Expr>` 表达树与 32 位 `ExprId(u32)` 句柄，源码输出完成即 O(1) 销毁整个 Arena，内存占用始终为 **O(单个方法)**。
3. **三级硬熔断器（`DecompileBudget`）**：
   - `max_insns`（默认 4096 条指令）
   - `max_blocks`（默认 512 个基本块）
   - `max_ms`（默认 2000ms）
   任一指标超限时，单方法立即优雅降级为带标签与资源内联的 Smali 注释块，并在 `ResponseEnvelope.coverage_gaps[]` 中显式报告 `decompile_fallback`，绝不崩溃或拖垮整个 APK 审查会话。

## 2. 编译流水线

```text
DEX code_item
  └─> dex-core::decode_code_item (全指令 + switch payload + try/catch)
       └─> dex-core::ControlFlowGraph::build (基本块 + 异常边)
            └─> dom::DomInfo::compute (RPO + Cooper-Harvey-Kennedy 支配树 + 回边与自然循环)
                 └─> ir::LiftContext::lift_block (寄存器类型传播 + new-instance/<init> 折叠 + invoke/move-result 折叠 + 资源 ID 内联)
                      └─> structurer::StructuredEmitter (while / if-else / switch / try-catch 结构化还原)
                           └─> Java/Kotlin 友好伪代码 + annotations.db 协同重命名/注释叠加
```

## 3. 已验证场景（单元测试 + CLI 回归）

- 条件分支极性翻转与单/双分支还原（`if (p0 != 0) { ... }`）
- 基于支配树回边识别的 `while` 自然循环还原（`while (v1 < p0) { ... }`）
- Android 资源常量内联注释（`0x7f010000 /* @string/app_name = "FE 演示" */`）
- `annotations.db` 重命名映射与备注实时叠加（不修改原 APK）
- 复杂度熔断触发后单方法降级 Smali 并上报 `coverage_gaps[]`
