use super::*;

#[test]
fn decompiles_if_branch_while_loop_resource_inline_and_renames() {
    let raw = fe_fixtures::sample_bytecode_dex();
    let dex = DexFile::parse(&raw).expect("parse bytecode dex");
    let idx = dex.find_class_def("com.fe.demo.Logic").unwrap().unwrap();
    let outline = dex.class_outline(idx).unwrap();

    let mut renames = BTreeMap::new();
    renames.insert("class:com.fe.demo.Logic".into(), "CryptoEngine".into());
    let mut comments = BTreeMap::new();
    comments.insert("class:com.fe.demo.Logic".into(), "Reviewed by AI".into());

    let res = decompile_class(
        &dex,
        &outline,
        None,
        DecompileBudget::default(),
        &renames,
        &comments,
        |rid| (rid == 0x7f01_0000).then(|| "@string/app_name = \"FE 演示\"".into()),
    );

    assert!(!res.any_fallback);
    assert!(res.source_code.contains("public class CryptoEngine"));
    assert!(
        res.source_code
            .contains("// [renamed from com.fe.demo.Logic]")
    );
    assert!(res.source_code.contains("// [note] Reviewed by AI"));
    assert!(
        res.source_code.contains("if (i != 0)"),
        "expected structured if in:\n{}",
        res.source_code
    );
    assert!(
        res.source_code
            .contains("0x7f010000 /* @string/app_name = \"FE 演示\" */"),
        "expected inline resource comment in:\n{}",
        res.source_code
    );
    assert!(
        res.source_code.contains("for (; i3 < i; i3++)"),
        "expected structured counted for-loop in:\n{}",
        res.source_code
    );
}

#[test]
fn complexity_fuse_falls_back_gracefully_to_smali() {
    let raw = fe_fixtures::sample_bytecode_dex();
    let dex = DexFile::parse(&raw).expect("parse bytecode dex");
    let idx = dex.find_class_def("com.fe.demo.Logic").unwrap().unwrap();
    let outline = dex.class_outline(idx).unwrap();

    let tight_budget = DecompileBudget {
        max_blocks: 1,
        max_insns: 100,
        max_ms: 1000,
    };
    let res = decompile_class(
        &dex,
        &outline,
        Some("check"),
        tight_budget,
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    assert!(res.any_fallback);
    assert_eq!(res.fallback_methods.len(), 1);
    assert!(res.source_code.contains("FE decompile_fallback"));
    assert!(res.source_code.contains("if-eqz"));
}

#[test]
fn fuses_fill_array_data_and_renders_baksmali_array_payload() {
    let mut b = fe_fixtures::SyntheticDexBuilder::new();
    // Type table sorted order: 0="Lcom/fe/demo/Keys;", 1="Ljava/lang/Object;", 2="[B"
    let byte_arr_ty = 2u16;
    // Bytecode:
    //   0000: const/4 v0, 4             (0x4012)
    //   0001: new-array v1, v0, [B      (0x0123, byte_arr_ty)
    //   0003: fill-array-data v1, +4    (0x0126, 0x0004, 0x0000) -> payload at pc=7
    //   0006: return-object v1          (0x0111)
    //   0007: fill-array-data-payload   (0x0300, width=1, size=4, [0x01, 0x02, 0x7f, 0xff])
    let insns: Vec<u16> = vec![
        0x4012,
        0x0123,
        byte_arr_ty,
        0x0126,
        0x0004,
        0x0000,
        0x0111,
        0x0300,
        0x0001,
        0x0004,
        0x0000,
        0x0201,
        0xff7f,
    ];
    b.add_class(fe_fixtures::DexClassSpec {
        descriptor: "Lcom/fe/demo/Keys;".into(),
        super_descriptor: Some("Ljava/lang/Object;".into()),
        interfaces: vec![],
        source_file: Some("Keys.java".into()),
        access_flags: 0x0001,
        fields: vec![],
        methods: vec![fe_fixtures::DexMethodSpec {
            name: "ivBytes".into(),
            params: vec![],
            return_type: "[B".into(),
            access_flags: 0x0009,
            is_direct: true,
            registers_size: 2,
            ins_size: 0,
            tries_size: 0,
            insns,
        }],
    });
    let raw = b.build();
    let dex = DexFile::parse(&raw).expect("parse keys dex");
    let idx = dex.find_class_def("com.fe.demo.Keys").unwrap().unwrap();
    let outline = dex.class_outline(idx).unwrap();

    let smali = dex.render_class_smali(&outline, |_| None);
    assert!(smali.contains(".source \"Keys.java\""), "smali:\n{smali}");
    assert!(smali.contains(".array-data 1"), "smali:\n{smali}");

    let dec = decompile_class(
        &dex,
        &outline,
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    assert_eq!(dec.engine_version, ENGINE_VERSION);
    assert!(
        dec.source_code
            .contains("new byte[]{0x01, 0x02, 0x7f, (byte) 0xff}"),
        "expected fused byte[] literal in:\n{}",
        dec.source_code
    );
}

#[test]
fn recovers_kotlin_coroutine_and_loop_break_in_decompiler_0_6() {
    let mut b = fe_fixtures::SyntheticDexBuilder::new();
    // Loop with early `break` when v0 == p0:
    //   0000: const/4 v0, 0           (0x0012)
    //   0001: const/4 v1, 10          (0x0013, 0x000a)  -> pc=1..3
    //   0003: if-ge v0, v1, +6 (->9)  (0x1035, 0x0006)  -> header loop cond: while (v0 < 10)
    //   0005: if-eq v0, p0(v2), +4 (->9) (0x2032, 0x0004) -> early break!
    //   0007: add-int/lit8 v0, v0, 1  (0x00d8, 0x0100)
    //   0009: goto -6 (->3) -> wait, let's adjust pc cleanly:
    //   0000: const/4 v0, 0           (0x0012)           [len 1]
    //   0001: const/16 v1, 10         (0x0113, 0x000a)   [len 2]
    //   0003: if-ge v0, v1, +7 (->10) (0x1035, 0x0007)   [len 2]
    //   0005: if-eq v0, v2, +5 (->10) (0x2032, 0x0005)   [len 2]
    //   0007: add-int/lit8 v0, v0, 1  (0x00d8, 0x0100)   [len 2]
    //   0009: goto -6 (->3)           (0xfa28)           [len 1]
    //   0010: return v0               (0x000f)           [len 1]
    let insns: Vec<u16> = vec![
        0x0012, 0x0113, 0x000a, 0x1035, 0x0007, 0x2032, 0x0005, 0x00d8, 0x0100, 0xfa28, 0x000f,
    ];
    b.add_class(fe_fixtures::DexClassSpec {
        descriptor: "Lcom/fe/demo/Flow$$ExternalSyntheticLambda0;".into(),
        super_descriptor: Some("Ljava/lang/Object;".into()),
        interfaces: vec![],
        source_file: Some("Flow.kt".into()),
        access_flags: 0x0001,
        fields: vec![],
        methods: vec![fe_fixtures::DexMethodSpec {
            name: "findStop".into(),
            params: vec!["I".into()],
            return_type: "I".into(),
            access_flags: 0x0009,
            is_direct: true,
            registers_size: 3,
            ins_size: 1,
            tries_size: 0,
            insns,
        }],
    });
    let raw = b.build();
    let dex = DexFile::parse(&raw).expect("parse flow dex");
    let idx = dex
        .find_class_def("com.fe.demo.Flow$$ExternalSyntheticLambda0")
        .unwrap()
        .unwrap();
    let outline = dex.class_outline(idx).unwrap();
    let dec = decompile_class(
        &dex,
        &outline,
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    assert!(
        dec.source_code.contains("// [D8/R8 synthetic lambda]"),
        "src:\n{}",
        dec.source_code
    );
    assert!(
        dec.source_code.contains("break;"),
        "expected structured break; in:\n{}",
        dec.source_code
    );
}

#[test]
fn decompiler_0_7_collapses_wide_long_args_and_tracks_reused_bool_param_type() {
    let smali = r#"
.class public final Lcom/fe/demo/WideCheck;
.super Ljava/lang/Object;

.method public static helper(JLjava/lang/String;)Z
.registers 4
const/4 v0, 0x1
return v0
.end method

.method public static testCall(Ljava/lang/Object;JLjava/lang/String;)I
.registers 6
invoke-static {p1, p2, p3}, Lcom/fe/demo/WideCheck;->helper(JLjava/lang/String;)Z
move-result p0
if-eqz p0, :L_false
const/4 v0, 0x1
return v0
:L_false
const/4 v0, 0x0
return v0
.end method
"#;
    let assembled = dex_core::assemble_smali_to_dex(&[smali]).expect("assemble smali");
    let dex = DexFile::parse(&assembled.dex_bytes).expect("parse dex");
    let idx = dex
        .find_class_def("com.fe.demo.WideCheck")
        .unwrap()
        .unwrap();
    let outline = dex.class_outline(idx).unwrap();
    let dec = decompile_class(
        &dex,
        &outline,
        Some("testCall"),
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    // Wide `long` arg (j, str) must collapse to 2 Java args `(j, str)` NOT 3 args!
    assert!(
        dec.source_code.contains("WideCheck.helper(j, str)"),
        "expected wide long arg collapsed to 2 args in:\n{}",
        dec.source_code
    );
    // Reused `p0` assigned `boolean` must NOT render `p0 == null`!
    assert!(
        !dec.source_code.contains("== null"),
        "boolean-reused param register must not compare against null:\n{}",
        dec.source_code
    );
}

#[test]
fn decompiler_folds_reused_param_register_and_boolean_returns() {
    let smali = r#"
.class public final Lcom/fe/demo/SchemeGate;
.super Ljava/lang/Object;

.method public static isAllowed(Ljava/lang/String;)Z
.registers 3
if-nez p0, :L_check
const/4 p0, 0x0
return p0
:L_check
const-string v0, "myapp"
invoke-virtual {v0, p0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
move-result p0
if-eqz p0, :L_allow
const/4 p0, 0x0
return p0
:L_allow
const/4 p0, 0x1
return p0
.end method
"#;
    let assembled = dex_core::assemble_smali_to_dex(&[smali]).expect("assemble smali");
    let dex = DexFile::parse(&assembled.dex_bytes).expect("parse dex");
    let idx = dex
        .find_class_def("com.fe.demo.SchemeGate")
        .unwrap()
        .unwrap();
    let outline = dex.class_outline(idx).unwrap();
    let dec = decompile_class(
        &dex,
        &outline,
        Some("isAllowed"),
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    assert!(
        dec.source_code.contains("return false;")
            && (dec.source_code.contains("return true;")
                || dec.source_code.contains("return !\"myapp\".equals(str);")
                || dec.source_code.contains("return \"myapp\".equals(str);")),
        "expected clean folded boolean returns in:\n{}",
        dec.source_code
    );
    assert!(
        !dec.source_code.contains("str = 1") && !dec.source_code.contains("return str;"),
        "reused param register must fold cleanly instead of `str = 1; return str;`:\n{}",
        dec.source_code
    );
}

#[test]
fn decompiler_0_8_fixes_loop_backedge_param_split_tail_return_and_hotpatch() {
    let smali = r#"
.class public Lcom/fe/demo/ControlFlowFixes;
.super Ljava/lang/Object;

.field public static $ic:Lcom/baidu/titan/sdk/runtime/Interceptable;

.method public static readStream(Ljava/io/InputStream;Ljava/io/OutputStream;[B)V
.registers 6
const/4 v1, -0x1
:L_loop
invoke-virtual {p0, p2}, Ljava/io/InputStream;->read([B)I
move-result v0
if-eq v0, v1, :L_done
const/4 v2, 0x0
invoke-virtual {p1, p2, v2, v0}, Ljava/io/OutputStream;->write([BII)V
goto :L_loop
:L_done
return-void
.end method

.method public static inspectHeaders(Landroid/webkit/WebResourceRequest;)Ljava/lang/String;
.registers 3
invoke-interface {p0}, Landroid/webkit/WebResourceRequest;->getRequestHeaders()Ljava/util/Map;
move-result-object p0
if-eqz p0, :L_nil
const-string v0, "Referer"
invoke-interface {p0, v0}, Ljava/util/Map;->get(Ljava/lang/Object;)Ljava/lang/Object;
move-result-object v0
check-cast v0, Ljava/lang/String;
return-object v0
:L_nil
const/4 v0, 0x0
return-object v0
.end method

.method public static sharedTailReturn(Ljava/lang/String;)Z
.registers 2
if-eqz p0, :L_false
const/4 p0, 0x1
goto :L_ret
:L_false
const/4 p0, 0x0
:L_ret
return p0
.end method

.method public withTitanStub(Ljava/lang/String;)Ljava/lang/String;
.registers 4
sget-object v0, Lcom/fe/demo/ControlFlowFixes;->$ic:Lcom/baidu/titan/sdk/runtime/Interceptable;
if-eqz v0, :L_real
invoke-interface {v0, p0, p1}, Lcom/baidu/titan/sdk/runtime/Interceptable;->invokeLLL(Ljava/lang/Object;Ljava/lang/Object;)Lcom/baidu/titan/sdk/runtime/InterceptResult;
move-result-object v1
if-eqz v1, :L_real
iget-object v0, v1, Lcom/baidu/titan/sdk/runtime/InterceptResult;->objValue:Ljava/lang/Object;
check-cast v0, Ljava/lang/String;
return-object v0
:L_real
invoke-virtual {p1}, Ljava/lang/String;->trim()Ljava/lang/String;
move-result-object v0
return-object v0
.end method
"#;
    let assembled = dex_core::assemble_smali_to_dex(&[smali]).expect("assemble smali");
    let dex = DexFile::parse(&assembled.dex_bytes).expect("parse dex");
    let idx = dex
        .find_class_def("com.fe.demo.ControlFlowFixes")
        .unwrap()
        .unwrap();
    let outline = dex.class_outline(idx).unwrap();

    // 1. Loop back-edge: `p0.read(p2)` MUST execute inside the `while` condition/body!
    let dec_loop = decompile_class(
        &dex,
        &outline,
        Some("readStream"),
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    let while_pos = dec_loop
        .source_code
        .find("while (")
        .expect("expected while loop");
    let read_pos = dec_loop
        .source_code
        .find(".read(")
        .expect("expected read() call");
    assert!(
        read_pos > while_pos,
        "read() must occur INSIDE while condition/body, not only before loop:\n{}",
        dec_loop.source_code
    );
    assert!(
        dec_loop.source_code.contains(".write("),
        "expected write() in loop body:\n{}",
        dec_loop.source_code
    );

    // 2. Non-leaf incompatible parameter overwrite: `p0` (WebResourceRequest) overwritten by `Map`
    // must split into a fresh local (`Map map = p0.getRequestHeaders();`), NOT `p0 = p0.getRequestHeaders();`!
    let dec_hdr = decompile_class(
        &dex,
        &outline,
        Some("inspectHeaders"),
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    assert!(
        !dec_hdr.source_code.contains("webResourceRequest = webResourceRequest.getRequestHeaders()"),
        "incompatible param overwrite must be split into typed local:\n{}",
        dec_hdr.source_code
    );
    assert!(
        dec_hdr.source_code.contains("Map requestHeaders = webResourceRequest.getRequestHeaders();"),
        "expected `Map requestHeaders = webResourceRequest.getRequestHeaders();` in:\n{}",
        dec_hdr.source_code
    );

    // 3. Shared tail return diamond: folds `p0 = 1; goto L_ret; ... return p0;` cleanly into `return str != null;` without `// goto` or dead `return flag;`!
    let dec_ret = decompile_class(
        &dex,
        &outline,
        Some("sharedTailReturn"),
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    assert!(
        dec_ret.source_code.contains("return str != null;")
            || (dec_ret.source_code.contains("return true;")
                && dec_ret.source_code.contains("return false;")),
        "expected folded boolean return in:\n{}",
        dec_ret.source_code
    );
    assert!(
        !dec_ret.source_code.contains("// goto L_")
            && !dec_ret.source_code.contains("str = 1")
            && !dec_ret.source_code.contains("return str;")
            && !dec_ret.source_code.contains("return flag;"),
        "must not emit dangling goto, dead tail return, or raw str = 1:\n{}",
        dec_ret.source_code
    );

    // 4. TitanRuntime hotpatch boilerplate folded by default, preserved when strip_boilerplate=false
    let dec_folded = decompile_class_with_options(
        &dex,
        &outline,
        Some("withTitanStub"),
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        true,
        |_| None,
    );
    assert!(
        dec_folded
            .source_code
            .contains("[hotpatch stub omitted: TitanRuntime ($ic)"),
        "expected TitanRuntime stub folded in:\n{}",
        dec_folded.source_code
    );
    assert!(
        dec_folded.source_code.contains("str.trim()"),
        "real method body must remain intact:\n{}",
        dec_folded.source_code
    );

    let dec_raw = decompile_class_with_options(
        &dex,
        &outline,
        Some("withTitanStub"),
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        false,
        |_| None,
    );
    assert!(
        dec_raw.source_code.contains("invokeLLL"),
        "raw boilerplate mode must keep original TitanRuntime stub:\n{}",
        dec_raw.source_code
    );
}

#[test]
fn decompiler_1_0_ssa_phi_hoisting_deboxing_access_and_lambda_inlining() {
    let smali_outer = r#"
.class public Lcom/fe/demo/Engine10;
.super Ljava/lang/Object;

.field private token:Ljava/lang/String;

.method static synthetic access$000(Lcom/fe/demo/Engine10;)Ljava/lang/String;
.registers 2
iget-object v0, p0, Lcom/fe/demo/Engine10;->token:Ljava/lang/String;
return-object v0
.end method

.method public pickBranch(Z)Ljava/lang/String;
.registers 4
if-eqz p1, :L_else
const-string v0, "primary"
goto :L_merge
:L_else
const/4 v0, 0x0
:L_merge
return-object v0
.end method

.method public static unboxInt(I)I
.registers 3
invoke-static {p0}, Ljava/lang/Integer;->valueOf(I)Ljava/lang/Integer;
move-result-object v0
invoke-virtual {v0}, Ljava/lang/Integer;->intValue()I
move-result v0
return v0
.end method

.method public useAccessor()Ljava/lang/String;
.registers 2
invoke-static {p0}, Lcom/fe/demo/Engine10;->access$000(Lcom/fe/demo/Engine10;)Ljava/lang/String;
move-result-object v0
return-object v0
.end method

.method public runTask()Ljava/lang/Runnable;
.registers 3
new-instance v0, Lcom/fe/demo/Engine10$$ExternalSyntheticLambda0;
invoke-direct {v0, p0}, Lcom/fe/demo/Engine10$$ExternalSyntheticLambda0;-><init>(Lcom/fe/demo/Engine10;)V
return-object v0
.end method
"#;
    let smali_lambda = r#"
.class public final synthetic Lcom/fe/demo/Engine10$$ExternalSyntheticLambda0;
.super Ljava/lang/Object;
.implements Ljava/lang/Runnable;

.field public final synthetic f$0:Lcom/fe/demo/Engine10;

.method public synthetic constructor <init>(Lcom/fe/demo/Engine10;)V
.registers 2
invoke-direct {p0}, Ljava/lang/Object;-><init>()V
iput-object p1, p0, Lcom/fe/demo/Engine10$$ExternalSyntheticLambda0;->f$0:Lcom/fe/demo/Engine10;
return-void
.end method

.method public final run()V
.registers 2
iget-object v0, p0, Lcom/fe/demo/Engine10$$ExternalSyntheticLambda0;->f$0:Lcom/fe/demo/Engine10;
invoke-virtual {v0}, Lcom/fe/demo/Engine10;->useAccessor()Ljava/lang/String;
return-void
.end method
"#;
    let assembled =
        dex_core::assemble_smali_to_dex(&[smali_outer, smali_lambda]).expect("assemble smali");
    let dex = DexFile::parse(&assembled.dex_bytes).expect("parse dex");
    let idx = dex.find_class_def("com.fe.demo.Engine10").unwrap().unwrap();
    let outline = dex.class_outline(idx).unwrap();
    let dec = decompile_class(
        &dex,
        &outline,
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    assert_eq!(dec.engine_version, ENGINE_VERSION);

    // 1. SSA + Phi + Bidirectional type inference + ProcessVariables:
    // `pickBranch`: `const/4 v0, 0x0` in else-branch must be coerced to `null` (via String Phi bound!)
    // and `String v0;` hoisted above `if` (or folded directly)!
    assert!(
        dec.source_code.contains("null") && !dec.source_code.contains("v0 = 0;"),
        "SSA Phi type inference must coerce 0 -> null for String diamond:\n{}",
        dec.source_code
    );
    // 2. Deboxing: `Integer.valueOf(p0).intValue()` -> `return p0;`
    assert!(
        !dec.source_code.contains("Integer.valueOf"),
        "deboxing must simplify Integer.valueOf(p0).intValue():\n{}",
        dec.source_code
    );
    // 3. Synthetic `access$000` inlined into `this.token` and stub removed!
    assert!(
        dec.source_code.contains("this.token") && !dec.source_code.contains("access$000"),
        "synthetic access$000 bridge must be inlined:\n{}",
        dec.source_code
    );

    // 4. D8 synthetic lambda inlining into `() -> this.useAccessor()`
    let lidx = dex
        .find_class_def("com.fe.demo.Engine10$$ExternalSyntheticLambda0")
        .unwrap()
        .unwrap();
    let l_outline = dex.class_outline(lidx).unwrap();
    let l_dec = decompile_class(
        &dex,
        &l_outline,
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    let inlined = try_inline_anonymous_class(&dec.source_code, &l_outline, &l_dec.source_code)
        .expect("expected D8 lambda inlined at call site");
    assert!(
        inlined.contains("() -> this.useAccessor()"),
        "expected concise Java lambda in:\n{inlined}"
    );
}

#[test]
fn synthetic_accessor_and_lambda_inlining_respect_code_boundaries_and_ctor_order() {
    // 1. String literal `"access$000(x)"` and identifier `my_access$000(x)` must NOT be rewritten
    let src = r#"public class Demo {
void f(Demo d) {
    String s = "access$000(d)";
    my_access$000(d);
    int x = Demo.access$000(d);
}
}"#;
    let rewritten = rewrite_synthetic_accessor_calls(
        src,
        "Demo",
        &[("access$000".into(), SyntheticAccessor::InstanceFieldGet("secret".into()))],
    );
    assert!(rewritten.contains("\"access$000(d)\""));
    assert!(rewritten.contains("my_access$000(d);"));
    assert!(rewritten.contains("int x = d.secret;"));

    // 2. Reordered constructor parameter -> field assignment (`this.f$0 = p1; this.f$00 = p0;`)
    let inner_outline = ClassOutline {
        class_def_idx: u32::MAX,
        canonical_id: "class:com.demo.Outer$$ExternalSyntheticLambda0".into(),
        descriptor: "Lcom/demo/Outer$$ExternalSyntheticLambda0;".into(),
        name: "com.demo.Outer$$ExternalSyntheticLambda0".into(),
        access_flags: vec!["public".into(), "final".into()],
        access_flags_raw: 0x11,
        super_class: Some("java.lang.Object".into()),
        interfaces: vec!["java.lang.Runnable".into()],
        source_file: None,
        fields: vec![
            dex_core::FieldOutline {
                canonical_id: "field:com.demo.Outer$$ExternalSyntheticLambda0#f$0:java.lang.String".into(),
                name: "f$0".into(),
                field_type: "java.lang.String".into(),
                descriptor: "Ljava/lang/String;".into(),
                access_flags: vec!["public".into(), "final".into()],
                access_flags_raw: 0x11,
                is_static: false,
                initial_value: None,
            },
            dex_core::FieldOutline {
                canonical_id: "field:com.demo.Outer$$ExternalSyntheticLambda0#f$00:java.lang.String".into(),
                name: "f$00".into(),
                field_type: "java.lang.String".into(),
                descriptor: "Ljava/lang/String;".into(),
                access_flags: vec!["public".into(), "final".into()],
                access_flags_raw: 0x11,
                is_static: false,
                initial_value: None,
            },
        ],
        methods: vec![
            MethodOutline {
                canonical_id: "method:com.demo.Outer$$ExternalSyntheticLambda0#<init>(java.lang.String,java.lang.String):void".into(),
                name: "<init>".into(),
                params: vec!["java.lang.String".into(), "java.lang.String".into()],
                return_type: "void".into(),
                access_flags: vec!["public".into()],
                access_flags_raw: 0x1,
                is_direct: true,
                is_native: false,
                is_abstract: false,
                code_off: None,
                registers_size: Some(3),
                ins_size: Some(3),
                outs_size: Some(1),
                insns_size: Some(5),
                tries_size: Some(0),
            },
            MethodOutline {
                canonical_id: "method:com.demo.Outer$$ExternalSyntheticLambda0#run():void".into(),
                name: "run".into(),
                params: vec![],
                return_type: "void".into(),
                access_flags: vec!["public".into()],
                access_flags_raw: 0x1,
                is_direct: false,
                is_native: false,
                is_abstract: false,
                code_off: None,
                registers_size: Some(3),
                ins_size: Some(1),
                outs_size: Some(2),
                insns_size: Some(4),
                tries_size: Some(0),
            },
        ],
    };
    let outer_src = "public class Outer {\n    void go(String first, String second) {\n        run(new Outer$$ExternalSyntheticLambda0(first, second));\n    }\n}\n";
    let inner_src = "public class Outer$$ExternalSyntheticLambda0 {\n    public Outer$$ExternalSyntheticLambda0(String p0, String p1) {\n        super();\n        this.f$0 = p1;\n        this.f$00 = p0;\n    }\n    public void run() {\n        log(this.f$0, this.f$00);\n    }\n}\n";
    let inlined = try_inline_anonymous_class(outer_src, &inner_outline, inner_src)
        .expect("should inline with exact ctor mapping");
    assert!(
        inlined.contains("() -> log(second, first)"),
        "expected exact ctor param mapping without prefix corruption:\n{inlined}"
    );
}

#[test]
fn r8_same_simple_name_import_collision_and_clean_branch_structuring() {
    let smali_neurons = r#"
.class public Lcom/demo/Neurons;
.super Ljava/lang/Object;

.field public localRef:Lcom/demo/e;

.method public dispatch(Ljava/lang/String;Z)Ljava/lang/String;
.registers 6
invoke-static {}, Lu91/e;->f()Lu91/e;
move-result-object v0
invoke-virtual {v0, p1}, Lu91/e;->n(Ljava/lang/String;)V
invoke-static {}, Lx72/e;->g()Ljava/lang/String;
move-result-object v1
if-nez p2, :skip_empty
goto :done
:skip_empty
invoke-virtual {v0, v1}, Lu91/e;->n(Ljava/lang/String;)V
:done
return-object v1
.end method
"#;
    let assembled =
        dex_core::assemble_smali_to_dex(&[smali_neurons]).expect("assemble neurons smali");
    let dex = DexFile::parse(&assembled.dex_bytes).expect("parse dex");
    let idx = dex.find_class_def("com.demo.Neurons").unwrap().unwrap();
    let outline = dex.class_outline(idx).unwrap();
    let dec = decompile_class(
        &dex,
        &outline,
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    let src = &dec.source_code;
    // 1. Must NOT import colliding single-letter R8 classes `u91.e` / `x72.e`
    assert!(
        !src.contains("import u91.e;") && !src.contains("import x72.e;"),
        "colliding R8 simple name `e` must NOT be imported:\n{src}"
    );
    // 2. Must qualify both calls so text/static tracing never confuses u91.e vs x72.e vs com.demo.e
    assert!(
        src.contains("u91.e.f()") && src.contains("x72.e.g()"),
        "expected fully-qualified u91.e.f() and x72.e.g() in:\n{src}"
    );
    // 3. Must NOT emit empty `else {}` or inverted empty `if (...) {} else {`
    assert!(
        !src.contains("} else {\n        }"),
        "expected empty else block stripped:\n{src}"
    );
    assert!(
        !src.contains(") {\n        } else {"),
        "expected empty if-then branch inverted cleanly:\n{src}"
    );
}

#[test]
fn static_values_kotlin_default_short_circuit_flag_and_try_tail_preservation() {
    let smali_utils = r#"
.class public Lcom/demo/UtilsKt;
.super Ljava/lang/Object;

.field public static final a:Ljava/lang/String; = "https://"
.field public static final PORT:I = 8443
.field public static final ENABLED:Z = true

.method public checkDefault(Ljava/lang/String;)Z
.registers 7
const-string v0, "http"
const/4 v1, 0x0
const/4 v2, 0x2
const/4 v3, 0x0
invoke-static {p1, v0, v1, v2, v3}, Lkotlin/text/StringsKt;->startsWith$default(Ljava/lang/String;Ljava/lang/String;ZILjava/lang/Object;)Z
move-result v0
return v0
.end method

.method public checkFlag(ZZ)I
.registers 5
if-nez p1, :set_true
if-nez p2, :set_true
const/4 v0, 0x0
goto :after
:set_true
const/4 v0, 0x1
:after
if-eqz v0, :ret_zero
const/4 v1, 0x42
return v1
:ret_zero
const/4 v1, 0x0
return v1
.end method

.method public tryWithTail(Ljava/lang/String;)Ljava/lang/String;
.registers 4
:try_start
invoke-virtual {p1}, Ljava/lang/String;->trim()Ljava/lang/String;
move-result-object v0
:try_end
.catch Ljava/lang/Exception; {:try_start .. :try_end} :catch_ex
goto :after_try
:catch_ex
move-exception v1
const-string v0, "fallback"
:after_try
const-string v1, "-tail-marker"
invoke-virtual {v0, v1}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
move-result-object v0
return-object v0
.end method
"#;
    let assembled =
        dex_core::assemble_smali_to_dex(&[smali_utils]).expect("assemble utils smali");
    let dex = DexFile::parse(&assembled.dex_bytes).expect("parse dex");
    let idx = dex.find_class_def("com.demo.UtilsKt").unwrap().unwrap();
    let outline = dex.class_outline(idx).unwrap();

    // 1. `FieldOutline.initial_value` decoded from DEX `static_values_off`
    let fa = outline.fields.iter().find(|f| f.name == "a").expect("field a");
    assert_eq!(fa.initial_value.as_deref(), Some("\"https://\""));
    let fp = outline.fields.iter().find(|f| f.name == "PORT").expect("field PORT");
    assert_eq!(fp.initial_value.as_deref(), Some("8443"));
    let fe = outline.fields.iter().find(|f| f.name == "ENABLED").expect("field ENABLED");
    assert_eq!(fe.initial_value.as_deref(), Some("true"));

    // 2. Smali disassembly preserves `= "https://"`
    let smali_out = dex.render_class_smali(&outline, |_| None);
    assert!(
        smali_out.contains(".field public static final a:Ljava/lang/String; = \"https://\""),
        "expected static_values in Smali disasm:\n{smali_out}"
    );

    // 3. Decompiled Java output renders static constants, Kotlin `$default`, flag assignment, and post-try tail!
    let dec = decompile_class(
        &dex,
        &outline,
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    let src = &dec.source_code;
    assert!(
        src.contains("public static final String a = \"https://\";")
            && src.contains("public static final int PORT = 8443;")
            && src.contains("public static final boolean ENABLED = true;"),
        "expected static_values constants in decompiled Java:\n{src}"
    );
    assert!(
        src.contains("StringsKt.startsWith(str, \"http\")") && !src.contains("startsWith$default"),
        "expected Kotlin $default mask decoded cleanly:\n{src}"
    );
    assert!(
        src.contains("||") || (src.contains("true") && src.contains("false")),
        "expected short-circuit flag assignment preserved cleanly:\n{src}"
    );
    assert!(
        src.contains("\"-tail-marker\"") && src.contains("\"fallback\""),
        "expected BOTH catch handler AND post-try method tail preserved (never truncated):\n{src}"
    );
}

#[test]
fn decompiler_1_1_cross_block_default_super_trampoline_scoping_and_coroutine() {
    let smali_main = r#"
.class public Lcom/demo/ReadabilitySuite;
.super Landroid/app/Activity;

.method public onCreate(Landroid/os/Bundle;)V
.registers 2
invoke-super {p0, p1}, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V
return-void
.end method

.method public crossBlockDefault(Ljava/lang/String;)I
.registers 6
const/4 v0, 0x0
const/4 v1, 0x2
const/4 v2, 0x0
const-string v3, ".json"
invoke-static {p1, v3, v0, v1, v2}, Lkotlin/text/StringsKt;->endsWith$default(Ljava/lang/String;Ljava/lang/String;ZILjava/lang/Object;)Z
move-result v3
if-eqz v3, :check_brace
const/4 v0, 0x1
return v0
:check_brace
const-string v3, "{"
invoke-static {p1, v3, v0, v1, v2}, Lkotlin/text/StringsKt;->startsWith$default(Ljava/lang/String;Ljava/lang/String;ZILjava/lang/Object;)Z
move-result v3
if-eqz v3, :fallback
const/4 v0, 0x2
return v0
:fallback
return v0
.end method

.method public trampolineShortCircuit(Ljava/lang/Integer;)I
.registers 4
if-nez p1, :check_val
goto :not_zero
:check_val
invoke-virtual {p1}, Ljava/lang/Integer;->intValue()I
move-result v0
if-nez v0, :not_zero
const/4 v0, 0x1
return v0
:not_zero
const/4 v0, 0x0
return v0
.end method

.method public scopedFlagAcrossBranches(ZZ)Z
.registers 4
if-eqz p1, :else_arm
const/4 v0, 0x1
goto :join
:else_arm
move v0, p2
:join
return v0
.end method
"#;
    let smali_coro = r#"
.class final Lcom/demo/FlowTask$1;
.super Lkotlin/coroutines/jvm/internal/SuspendLambda;

.field L$0:Ljava/lang/Object;
.field label:I

.method public final invokeSuspend(Ljava/lang/Object;)Ljava/lang/Object;
.registers 6
move-object v0, p0
invoke-static {}, Lkotlin/coroutines/intrinsics/IntrinsicsKt;->getCOROUTINE_SUSPENDED()Ljava/lang/Object;
move-result-object v1
iget v2, v0, Lcom/demo/FlowTask$1;->label:I
const/4 v3, 0x1
if-eqz v2, :case_0
if-eq v2, v3, :case_1
const/4 v4, 0x2
if-eq v2, v4, :case_2
new-instance v0, Ljava/lang/IllegalStateException;
const-string v1, "call to 'resume' before 'invoke' with coroutine"
invoke-direct {v0, v1}, Ljava/lang/IllegalStateException;-><init>(Ljava/lang/String;)V
throw v0
:case_0
iput v3, v0, Lcom/demo/FlowTask$1;->label:I
return-object v1
:case_1
const/4 v4, 0x2
iput v4, v0, Lcom/demo/FlowTask$1;->label:I
return-object v1
:case_2
iget-object v0, v0, Lcom/demo/FlowTask$1;->L$0:Ljava/lang/Object;
return-object v0
.end method
"#;
    let assembled = dex_core::assemble_smali_to_dex(&[smali_main, smali_coro])
        .expect("assemble v1.1 readability suite");
    let dex = DexFile::parse(&assembled.dex_bytes).expect("parse dex");

    // 1. ReadabilitySuite checks: ENGINE_VERSION, invoke-super, cross-block $default, trampoline short-circuit, lexical scoping
    let idx1 = dex
        .find_class_def("com.demo.ReadabilitySuite")
        .unwrap()
        .unwrap();
    let outline1 = dex.class_outline(idx1).unwrap();
    let dec1 = decompile_class(
        &dex,
        &outline1,
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    assert_eq!(dec1.engine_version, ENGINE_VERSION);
    let src1 = &dec1.source_code;
    assert!(
        src1.contains("super.onCreate(bundle);"),
        "invoke-super on `this` must render `super.onCreate(bundle);`:\n{src1}"
    );
    assert!(
        src1.contains("StringsKt.endsWith(str, \".json\")")
            && src1.contains("StringsKt.startsWith(str, \"{\")")
            && !src1.contains("$default("),
        "cross-block SSA constants must fold Kotlin `$default` across multiple blocks:\n{src1}"
    );
    assert!(
        !src1.contains("// goto L_"),
        "trampoline short-circuit & structured branches must produce zero `// goto`:\n{src1}"
    );
    assert!(
        src1.contains("boolean ") && !src1.contains("if (z) {\n            boolean "),
        "flag assigned in sibling branches must be hoisted to enclosing lexical scope:\n{src1}"
    );

    // 2. Kotlin coroutine state machine: `this`-alias + `COROUTINE_SUSPENDED` + flat `switch`
    let idx2 = dex.find_class_def("com.demo.FlowTask$1").unwrap().unwrap();
    let outline2 = dex.class_outline(idx2).unwrap();
    let dec2 = decompile_class(
        &dex,
        &outline2,
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    let src2 = &dec2.source_code;
    assert!(
        src2.contains("switch (")
            && src2.contains("case 0: // initial entry")
            && src2.contains("case 1: // resume point 1")
            && src2.contains("case 2: // resume point 2")
            && src2.contains("default:"),
        "coroutine `if`-cascade must flatten into ascending `switch`:\n{src2}"
    );
    assert!(
        src2.contains("this.label = 1;")
            && src2.contains("return COROUTINE_SUSPENDED;")
            && !src2.contains("= this;"),
        "coroutine must eliminate `this`-alias & inline `COROUTINE_SUSPENDED` + constant labels:\n{src2}"
    );
}

#[test]
fn decompiler_1_2_named_vars_coalesced_try_string_switch_kotlin_cleanup_coroutine_fold_and_lambda()
{
    // 1. Interface with typed params (#1)
    let smali_iface = r#"
.class public interface abstract Lcom/demo/IJsBridgeHandler;
.super Ljava/lang/Object;

.method public abstract execute(Lcom/demo/IJsBridgeContextV2;Lorg/json/JSONObject;Lkotlin/coroutines/Continuation;)Ljava/lang/Object;
.end method
"#;

    // 2. Concrete class with:
    //    - Adjacent identical-handler try ranges (#2)
    //    - Dead `Unit.INSTANCE` overwrite of param + dead `if (Unit.INSTANCE == null)` (#2, #6)
    //    - Two-stage javac/kotlinc String switch (`hashCode` + `equals` -> `switch(idx)`) (#5)
    //    - Stateless Kotlin Lambda (`Outer$run$1.INSTANCE`) + capturing Kotlin Lambda (`new Outer$run$2(...)`) (#7)
    let smali_main = r#"
.class public Lcom/demo/V12Suite;
.super Ljava/lang/Object;

.method public handleAction(Ljava/lang/String;Lcom/demo/IJsBridgeContextV2;)I
.registers 6
const/4 v0, -0x1
invoke-virtual {p1}, Ljava/lang/String;->hashCode()I
move-result v1
sparse-switch v1, :sswitch_hashes
goto :after_hash
:case_alpha_hash
const-string v2, "alpha"
invoke-virtual {p1, v2}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
move-result v1
if-eqz v1, :after_hash
const/4 v0, 0x0
goto :after_hash
:case_beta_hash
const-string v2, "beta"
invoke-virtual {p1, v2}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
move-result v1
if-eqz v1, :after_hash
const/4 v0, 0x1
:after_hash
packed-switch v0, :pswitch_dispatch
const/4 v1, 0x0
return v1
:do_alpha
const/16 v1, 0xa
return v1
:do_beta
const/16 v1, 0x14
return v1
:sswitch_hashes
.sparse-switch
    0x2e15a4 -> :case_beta_hash
    0x589b15e -> :case_alpha_hash
.end sparse-switch
:pswitch_dispatch
.packed-switch 0x0
    :do_alpha
    :do_beta
.end packed-switch
.end method

.method public kotlinCleanupAndCoalescedTry(Lorg/json/JSONObject;)V
.registers 4
sget-object v0, Lkotlin/Unit;->INSTANCE:Lkotlin/Unit;
if-nez v0, :not_null
const-string v1, "DEAD_BRANCH"
invoke-virtual {p1, v1}, Lorg/json/JSONObject;->optString(Ljava/lang/String;)Ljava/lang/String;
:not_null
:try_start_a
invoke-static {}, Lcom/demo/Helper;->stepOne()Lkotlin/Unit;
move-result-object v0
:try_end_a
.catch Ljava/lang/Exception; {:try_start_a .. :try_end_a} :catch_all
const/4 v1, 0x1
:try_start_b
invoke-static {}, Lcom/demo/Helper;->stepTwo()V
:try_end_b
.catch Ljava/lang/Exception; {:try_start_b .. :try_end_b} :catch_all
sget-object p1, Lkotlin/Unit;->INSTANCE:Lkotlin/Unit;
return-void
:catch_all
move-exception v0
invoke-virtual {v0}, Ljava/lang/Throwable;->printStackTrace()V
return-void
.end method

.method public invokeLambdas()V
.registers 3
sget-object v0, Lcom/demo/V12Suite$run$1;->INSTANCE:Lcom/demo/V12Suite$run$1;
invoke-static {v0}, Lcom/demo/Helper;->accept(Lkotlin/jvm/functions/Function1;)V
return-void
.end method
"#;

    // 3. Stateless Kotlin Lambda with bridge synthetic `invoke(Object)` + real `invoke(String)` (#7)
    let smali_lambda = r#"
.class final Lcom/demo/V12Suite$run$1;
.super Lkotlin/jvm/internal/Lambda;
.implements Lkotlin/jvm/functions/Function1;

.field public static final INSTANCE:Lcom/demo/V12Suite$run$1;

.method public bridge synthetic invoke(Ljava/lang/Object;)Ljava/lang/Object;
.registers 3
check-cast p1, Ljava/lang/String;
invoke-virtual {p0, p1}, Lcom/demo/V12Suite$run$1;->invoke(Ljava/lang/String;)Ljava/lang/String;
move-result-object v0
return-object v0
.end method

.method public final invoke(Ljava/lang/String;)Ljava/lang/String;
.registers 3
invoke-virtual {p1}, Ljava/lang/String;->trim()Ljava/lang/String;
move-result-object v0
return-object v0
.end method
"#;

    // 4. Coroutine SuspendLambda for `--fold-coroutines` (#4)
    let smali_coro = r#"
.class final Lcom/demo/SuspendJob$1;
.super Lkotlin/coroutines/jvm/internal/SuspendLambda;

.field L$0:Ljava/lang/Object;
.field label:I

.method public final invokeSuspend(Ljava/lang/Object;)Ljava/lang/Object;
.registers 5
invoke-static {}, Lkotlin/coroutines/intrinsics/IntrinsicsKt;->getCOROUTINE_SUSPENDED()Ljava/lang/Object;
move-result-object v0
iget v1, p0, Lcom/demo/SuspendJob$1;->label:I
const/4 v2, 0x1
if-eqz v1, :case_0
if-ne v1, v2, :bad_state
invoke-static {p1}, Lkotlin/ResultKt;->throwOnFailure(Ljava/lang/Object;)V
goto :done
:bad_state
new-instance v0, Ljava/lang/IllegalStateException;
const-string v1, "call to 'resume' before 'invoke' with coroutine"
invoke-direct {v0, v1}, Ljava/lang/IllegalStateException;-><init>(Ljava/lang/String;)V
throw v0
:case_0
invoke-static {p1}, Lkotlin/ResultKt;->throwOnFailure(Ljava/lang/Object;)V
iput v2, p0, Lcom/demo/SuspendJob$1;->label:I
invoke-static {}, Lcom/demo/Helper;->fetchRemote()Ljava/lang/Object;
move-result-object p1
if-ne p1, v0, :done
return-object v0
:done
invoke-static {}, Lcom/demo/Helper;->afterFetch()V
sget-object v0, Lkotlin/Unit;->INSTANCE:Lkotlin/Unit;
return-object v0
.end method
"#;

    let assembled =
        dex_core::assemble_smali_to_dex(&[smali_iface, smali_main, smali_lambda, smali_coro])
            .expect("assemble v1.2 suite");
    let dex = DexFile::parse(&assembled.dex_bytes).expect("parse dex");

    // Check #1: interface signature typed param names
    let idx_if = dex
        .find_class_def("com.demo.IJsBridgeHandler")
        .unwrap()
        .unwrap();
    let dec_if = decompile_class(
        &dex,
        &dex.class_outline(idx_if).unwrap(),
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    assert!(
        dec_if.source_code.contains(
            "Object execute(IJsBridgeContextV2 iJsBridgeContextV2, JSONObject jSONObject, Continuation continuation);"
        ),
        "interface params must use JADX-style type-derived names:\n{}",
        dec_if.source_code
    );

    // Check #1, #2, #5, #6, #7 on V12Suite
    let idx_main = dex.find_class_def("com.demo.V12Suite").unwrap().unwrap();
    let dec_main = decompile_class(
        &dex,
        &dex.class_outline(idx_main).unwrap(),
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    let src = &dec_main.source_code;
    assert_eq!(dec_main.engine_version, "fe-decompiler-1.4");
    // #1: typed params in concrete method
    assert!(
        src.contains("handleAction(String str, IJsBridgeContextV2 iJsBridgeContextV2)"),
        "concrete method must use typed param names:\n{src}"
    );
    // #5: two-stage String switch lifted to clean `switch (str)`
    assert!(
        src.contains("switch (str)")
            && src.contains("case \"alpha\":")
            && src.contains("case \"beta\":")
            && !src.contains(".hashCode()"),
        "two-stage String switch must be lifted cleanly:\n{src}"
    );
    // #6: `if (Unit.INSTANCE == null)` dead branch folded away & dead `Unit` store eliminated
    assert!(
        !src.contains("DEAD_BRANCH"),
        "constant `Unit.INSTANCE == null` dead branch must be folded away:\n{src}"
    );
    assert!(
        !src.contains("jSONObject = Unit.INSTANCE"),
        "dead parameter overwrite `p = Unit.INSTANCE;` must be removed:\n{src}"
    );
    assert!(
        src.contains("Helper.stepOne();") && !src.contains("Unit unit = Helper.stepOne();"),
        "dead Unit return value must become bare expression statement:\n{src}"
    );
    // #2: adjacent identical-handler try ranges coalesced into a SINGLE try block
    assert_eq!(
        src.matches("try {").count(),
        1,
        "adjacent identical-handler try blocks must coalesce into 1 try:\n{src}"
    );

    // #7: Stateless Kotlin Lambda (`V12Suite$run$1.INSTANCE`) inlined cleanly!
    let idx_lam = dex
        .find_class_def("com.demo.V12Suite$run$1")
        .unwrap()
        .unwrap();
    let lam_outline = dex.class_outline(idx_lam).unwrap();
    let dec_lam = decompile_class(
        &dex,
        &lam_outline,
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    let inlined = try_inline_anonymous_class(src, &lam_outline, &dec_lam.source_code)
        .unwrap_or_else(|| {
            panic!(
                "stateless Kotlin Lambda `.INSTANCE` must inline:\nouter:\n{src}\ninner:\n{}",
                dec_lam.source_code
            )
        });
    assert!(
        inlined.contains("(str) ->") && inlined.contains("str.trim()"),
        "inlined Kotlin Lambda must render arrow expression:\n{inlined}"
    );

    // #4: `--fold-coroutines` folds state-machine boilerplate while keeping business calls
    let idx_coro = dex.find_class_def("com.demo.SuspendJob$1").unwrap().unwrap();
    let coro_outline = dex.class_outline(idx_coro).unwrap();
    let full_coro = decompile_class_with_full_options(
        &dex,
        &coro_outline,
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        DecompileOptions {
            strip_boilerplate: true,
            fold_coroutines: false,
        },
        |_| None,
    );
    let folded_coro = decompile_class_with_full_options(
        &dex,
        &coro_outline,
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        DecompileOptions {
            strip_boilerplate: true,
            fold_coroutines: true,
        },
        |_| None,
    );
    assert!(
        full_coro.source_code.contains("this.label = 1;"),
        "full coroutine view must keep label assignment:\n{}",
        full_coro.source_code
    );
    assert!(
        folded_coro.source_code.contains("Coroutine state-machine folded")
            && folded_coro.source_code.contains("Helper.fetchRemote(); // suspend")
            && folded_coro.source_code.contains("Helper.afterFetch()")
            && !folded_coro.source_code.contains("this.label = 1;")
            && !folded_coro.source_code.contains("ResultKt.throwOnFailure"),
        "folded coroutine view must collapse state-machine plumbing while preserving calls:\n{}",
        folded_coro.source_code
    );
}

#[test]
fn decompiler_1_3_synchronized_split_handler_foreach_array_empty_catch_and_while_true() {
    let smali_v13 = r#"
.class public Lcom/demo/V13Suite;
.super Ljava/lang/Object;

.field private final lock:Ljava/lang/Object;
.field private items:Ljava/util/List;
.field private running:Z

.method public splitSyncMonitor(Ljava/lang/String;)Ljava/lang/Object;
.registers 5
iget-object v0, p0, Lcom/demo/V13Suite;->lock:Ljava/lang/Object;
monitor-enter v0
:try_start_0
invoke-static {p1}, Lcom/demo/Helper;->lookup(Ljava/lang/String;)Ljava/lang/Object;
move-result-object v1
monitor-exit v0
:try_end_0
.catchall {:try_start_0 .. :try_end_0} :catch_unlock
return-object v1
:catch_unlock
move-exception v2
:try_start_1
monitor-exit v0
:try_end_1
.catchall {:try_start_1 .. :try_end_1} :catch_unlock
throw v2
.end method

.method public inlinedIteratorForEach()V
.registers 4
iget-object v0, p0, Lcom/demo/V13Suite;->items:Ljava/util/List;
invoke-interface {v0}, Ljava/util/List;->iterator()Ljava/util/Iterator;
move-result-object v0
:loop_it
invoke-interface {v0}, Ljava/util/Iterator;->hasNext()Z
move-result v1
if-eqz v1, :done_it
invoke-interface {v0}, Ljava/util/Iterator;->next()Ljava/lang/Object;
move-result-object v1
check-cast v1, Ljava/lang/String;
invoke-static {v1}, Lcom/demo/Helper;->consume(Ljava/lang/String;)V
goto :loop_it
:done_it
return-void
.end method

.method public indexedArrayForEach([Ljava/lang/String;)V
.registers 5
array-length v0, p1
const/4 v1, 0x0
:loop_arr
if-ge v1, v0, :done_arr
aget-object v2, p1, v1
invoke-static {v2}, Lcom/demo/Helper;->consume(Ljava/lang/String;)V
add-int/lit8 v1, v1, 0x1
goto :loop_arr
:done_arr
return-void
.end method

.method public sequentialEmptyCatches([I)V
.registers 4
const/4 v0, 0x0
const/4 v1, 0x1
:try_start_a
aput v1, p1, v0
:try_end_a
.catch Ljava/lang/NoSuchFieldError; {:try_start_a .. :try_end_a} :after_a
:after_a
const/4 v0, 0x1
const/4 v1, 0x2
:try_start_b
aput v1, p1, v0
:try_end_b
.catch Ljava/lang/NoSuchFieldError; {:try_start_b .. :try_end_b} :after_b
:after_b
return-void
.end method

.method public loopWithTryFinallyExit()V
.registers 4
const/4 v0, 0x0
:loop_head
const/4 v1, 0x1
:try_start_loop
invoke-static {}, Lcom/demo/Helper;->hasMore()Z
move-result v2
if-eqz v2, :exit_loop
invoke-static {}, Lcom/demo/Helper;->tick()V
:try_end_loop
.catchall {:try_start_loop .. :try_end_loop} :fin_loop
goto :loop_head
:exit_loop
iput-boolean v0, p0, Lcom/demo/V13Suite;->running:Z
return-void
:fin_loop
move-exception v2
iput-boolean v0, p0, Lcom/demo/V13Suite;->running:Z
throw v2
.end method
"#;
    let assembled =
        dex_core::assemble_smali_to_dex(&[smali_v13]).expect("assemble v1.3 suite");
    let dex = DexFile::parse(&assembled.dex_bytes).expect("parse dex");
    let idx = dex.find_class_def("com.demo.V13Suite").unwrap().unwrap();
    let dec = decompile_class(
        &dex,
        &dex.class_outline(idx).unwrap(),
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    let src = &dec.source_code;
    assert_eq!(dec.engine_version, "fe-decompiler-1.4");

    // 1. D8/R8 split self-protected synchronized block cleanly recovered (with semantic `lock` var name!)
    assert!(
        src.contains("synchronized (lock) {")
            && !src.contains("// synchronized enter")
            && !src.contains("// synchronized exit"),
        "split D8 monitor-exit handler must recover clean `synchronized (lock)`:\n{src}"
    );
    // 2. Inlined `Iterator` for-each recovered without dead `Iterator` line
    assert!(
        src.contains("for (String str : this.items)")
            && !src.contains(".iterator();")
            && !src.contains(".hasNext()"),
        "inlined single-use Iterator loop must lift to `for (String str : this.items)`:\n{src}"
    );
    // 3. Indexed array `for-each` recovered without dead `int i = 0;` / `length`
    assert!(
        src.contains("for (String str : strArr)"),
        "indexed array loop must lift to `for (String str : strArr)`:\n{src}"
    );
    // 4. Sequential empty catches stay flat (not nested!) with zero `// goto`
    assert_eq!(
        src.matches("catch (NoSuchFieldError unused) {}").count(),
        2,
        "sequential empty catches must render flat `catch (NoSuchFieldError unused) {{}}`:\n{src}"
    );
    // 5. Loop with try/finally exit lifts to `while (true)` with zero `// goto`
    assert!(
        src.contains("while (true) {") && !src.contains("// goto L_"),
        "natural loop with try/finally exit must lift to `while (true)` with zero `// goto`:\n{src}"
    );
}

#[test]
fn semantic_param_recovery_with_move_alias_and_labeled_outer_loop_break() {
    let smali = r#"
.class public Lcom/demo/Phase1Suite;
.super Ljava/lang/Object;

.method public verifyAndSearch(Ljava/lang/String;I[[I)I
.registers 10
move-object v0, p1
const-string v1, "sessionToken"
invoke-static {v0, v1}, Lcom/google/common/base/Preconditions;->checkNotNull(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;
const/4 v2, 0x0
const/4 v3, 0x0
:outer_head
array-length v4, p3
if-ge v3, v4, :outer_exit
aget-object v5, p3, v3
const/4 v6, 0x0
:inner_head
array-length v4, v5
if-ge v6, v4, :inner_exit
aget v4, v5, v6
if-ne v4, p2, :not_found
const/4 v2, 0x1
goto :outer_exit
:not_found
add-int/lit8 v6, v6, 0x1
goto :inner_head
:inner_exit
add-int/lit8 v3, v3, 0x1
goto :outer_head
:outer_exit
invoke-static {v2}, Lcom/demo/Helper;->record(I)V
invoke-static {v2}, Lcom/demo/Helper;->flush(I)V
invoke-static {v2}, Lcom/demo/Helper;->seal(I)V
invoke-static {v2}, Lcom/demo/Helper;->finish(I)V
return v2
.end method
"#;
    let assembled = dex_core::assemble_smali_to_dex(&[smali]).expect("assemble phase1 suite");
    let dex = DexFile::parse(&assembled.dex_bytes).expect("parse dex");
    let idx = dex.find_class_def("com.demo.Phase1Suite").unwrap().unwrap();
    let dec = decompile_class(
        &dex,
        &dex.class_outline(idx).unwrap(),
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    let src = &dec.source_code;
    assert!(
        src.contains("String sessionToken"),
        "Preconditions.checkNotNull through move-object alias must recover param name `sessionToken`:\n{src}"
    );
    assert!(
        src.contains("loop0:") && src.contains("break loop0;") && !src.contains("// goto L_"),
        "nested loop breaking to outer exit must emit labeled `loop0:` + `break loop0;` with zero `// goto`:\n{src}"
    );
}

#[test]
fn micro_vm_annotates_decrypted_strings_inline_during_decompilation() {
    let secret = b"https://hidden-api.internal/v2";
    let xored: Vec<u8> = secret.iter().map(|b| b ^ 0x37).collect();
    let arr_lines: String = xored
        .iter()
        .map(|b| format!("        {:#04x}t", *b as i8))
        .collect::<Vec<_>>()
        .join("\n");

    let smali = format!(
        r#"
.class public Lcom/demo/SecretCaller;
.super Ljava/lang/Object;

.method public static dec([BI)Ljava/lang/String;
    .registers 6
    array-length v0, p0
    new-array v1, v0, [B
    const/4 v2, 0x0
    :lp
    if-ge v2, v0, :dn
    aget-byte v3, p0, v2
    xor-int/2addr v3, p1
    int-to-byte v3, v3
    aput-byte v3, v1, v2
    add-int/lit8 v2, v2, 0x1
    goto :lp
    :dn
    new-instance v2, Ljava/lang/String;
    invoke-direct {{v2, v1}}, Ljava/lang/String;-><init>([B)V
    return-object v2
.end method

.method public static endpoint()Ljava/lang/String;
    .registers 4
    const/16 v0, {len}
    new-array v1, v0, [B
    fill-array-data v1, :enc
    const/16 v2, 0x37
    invoke-static {{v1, v2}}, Lcom/demo/SecretCaller;->dec([BI)Ljava/lang/String;
    move-result-object v3
    return-object v3

    :enc
    .array-data 1
{arr_lines}
    .end array-data
.end method
"#,
        len = xored.len(),
        arr_lines = arr_lines
    );

    let assembled = dex_core::assemble_smali_to_dex(&[smali.as_str()]).expect("assemble");
    let dex = DexFile::parse(&assembled.dex_bytes).expect("parse");
    let idx = dex
        .find_class_def("com.demo.SecretCaller")
        .unwrap()
        .unwrap();
    let dec = decompile_class(
        &dex,
        &dex.class_outline(idx).unwrap(),
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    let src = &dec.source_code;
    assert!(
        src.contains("/* => \"https://hidden-api.internal/v2\" */"),
        "decompiler must annotate Micro-VM decrypted strings inline:\n{src}"
    );
}

#[test]
fn decompiler_1_4_semantic_local_names_and_array_init_folding() {
    let smali = r#"
.class public Lcom/demo/Readability;
.super Ljava/lang/Object;

.method public static read(Landroid/net/Uri;)Ljava/lang/Object;
    .registers 5

    const-string v0, "target_url"
    invoke-virtual {p0, v0}, Landroid/net/Uri;->getQueryParameter(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v1

    const/4 v2, 0x2
    new-array v3, v2, [Ljava/lang/Object;
    const/4 v2, 0x0
    aput-object v1, v3, v2
    const/4 v2, 0x1
    aput-object v1, v3, v2

    return-object v3
.end method
"#;
    let assembled = dex_core::assemble_smali_to_dex(&[smali]).expect("assemble");
    let dex = DexFile::parse(&assembled.dex_bytes).expect("parse");
    let idx = dex.find_class_def("com.demo.Readability").unwrap().unwrap();
    let dec = decompile_class(
        &dex,
        &dex.class_outline(idx).unwrap(),
        None,
        DecompileBudget::default(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| None,
    );
    let src = &dec.source_code;
    assert!(
        src.contains("targetUrl"),
        "expected semantic local name `targetUrl` from getQueryParameter(\"target_url\"):\n{src}"
    );
    assert!(
        src.contains("new Object[]{targetUrl, targetUrl}"),
        "expected folded array initializer `new Object[]{{targetUrl, targetUrl}}`:\n{src}"
    );
}
