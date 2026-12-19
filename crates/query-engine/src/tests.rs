use super::*;

#[test]
fn inspect_manifest_classes_outline_on_valid_apk() {
    let session = ApkSession::from_bytes(fe_fixtures::minimal_valid_apk()).expect("open");

    let inspect = session.inspect();
    assert!(inspect.anomalies.is_empty());
    assert!(inspect.coverage_gaps.is_empty());
    assert_eq!(inspect.data.total_class_count, 3);
    assert_eq!(inspect.data.dex_files.len(), 2);
    assert!(inspect.data.has_apk_sig_block);
    assert_eq!(
        inspect.data.manifest.as_ref().unwrap().package,
        "com.fe.demo"
    );
    assert_eq!(
        inspect.data.native_libs_by_abi.get("arm64-v8a"),
        Some(&vec!["libdemo.so".to_string()])
    );

    let page1 = session
        .classes(ClassesQuery {
            limit: 2,
            ..Default::default()
        })
        .expect("page1");
    assert!(page1.partial);
    assert_eq!(page1.next_cursor.as_deref(), Some("2"));
    assert_eq!(page1.data.items.len(), 2);

    let page2 = session
        .classes(ClassesQuery {
            limit: 2,
            cursor: page1.next_cursor,
            ..Default::default()
        })
        .expect("page2");
    assert!(!page2.partial);
    assert_eq!(page2.data.items.len(), 1);
    assert_eq!(page2.data.items[0].dex, "classes2.dex");

    let outline = session
        .outline("com.fe.demo.net.ApiClient")
        .expect("outline ApiClient");
    assert_eq!(outline.data.dex, "classes2.dex");
    assert_eq!(outline.data.outline.methods.len(), 1);
    assert_eq!(outline.data.outline.methods[0].name, "fetch");
}

#[test]
fn malformed_apk_recovers_and_reports_anomalies() {
    let session =
        ApkSession::from_bytes(fe_fixtures::malformed_tolerant_apk()).expect("open malformed");
    let inspect = session.inspect();
    assert_eq!(
        inspect.data.manifest.as_ref().unwrap().package,
        "com.fe.demo"
    );
    assert_eq!(inspect.data.total_class_count, 2);
    let kinds: Vec<&str> = inspect.anomalies.iter().map(|a| a.kind.as_str()).collect();
    assert!(kinds.contains(&"fake_encryption_flag"));
    assert!(kinds.contains(&"lfh_cd_mismatch"));
    assert!(kinds.contains(&"unknown_axml_chunk"));
    assert!(kinds.contains(&"wiped_attribute_name_recovered"));
    assert!(kinds.contains(&"duplicate_zip_entry"));
    assert!(kinds.contains(&"trailing_data_after_eocd"));
}

#[test]
fn no_dex_apk_emits_honest_coverage_gap() {
    let session = ApkSession::from_bytes(fe_fixtures::no_dex_apk()).expect("open no-dex");
    let inspect = session.inspect();
    assert_eq!(inspect.data.total_class_count, 0);
    assert!(
        inspect
            .coverage_gaps
            .iter()
            .any(|g| g.kind == "no_standard_dex_found")
    );
}

#[test]
fn parallel_multidex_indexing_and_warm_cache_hit_performance() {
    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated(
        "AndroidManifest.xml",
        &fe_fixtures::sample_manifest_axml(false),
    )
    .add_deflated("resources.arsc", &fe_fixtures::sample_modern_arsc(false));

    // Synthesize 4 DEX files x 50 classes = 200 classes with real bytecode
    for d in 0..4usize {
        let mut db = fe_fixtures::SyntheticDexBuilder::new();
        for c in 0..50usize {
            db.add_class(fe_fixtures::DexClassSpec {
                descriptor: format!("Lcom/fe/bench/dex{d}/Worker{c};"),
                super_descriptor: Some("Ljava/lang/Object;".into()),
                interfaces: vec![],
                source_file: Some(format!("Worker{c}.java")),
                access_flags: 0x0001,
                fields: vec![fe_fixtures::DexFieldSpec {
                    name: "id".into(),
                    ty: "I".into(),
                    access_flags: 0x0002,
                    is_static: false,
                }],
                methods: vec![fe_fixtures::DexMethodSpec {
                    name: "run".into(),
                    params: vec!["I".into()],
                    return_type: "I".into(),
                    access_flags: 0x0001,
                    is_direct: false,
                    insns: vec![0x00d8, 0x0101, 0x000f],
                    registers_size: 2,
                    ins_size: 2,
                    tries_size: 0,
                }],
            });
        }
        let member = if d == 0 {
            "classes.dex".to_string()
        } else {
            format!("classes{}.dex", d + 1)
        };
        apk.add_stored(member, &db.build());
    }

    let cache_dir = std::env::temp_dir().join(format!("fe-bench-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_dir);

    let session = ApkSession::from_bytes(apk.build())
        .expect("open multidex bench")
        .with_cache_dir(cache_dir.clone());

    let cold = session
        .search(SearchQuery {
            query: "Worker42".into(),
            scopes: vec!["classes".into()],
            limit: 20,
            ..Default::default()
        })
        .expect("cold search");
    assert!(!cold.stats.cache_hit);
    assert_eq!(cold.data.total, 4);

    let warm = session
        .search(SearchQuery {
            query: "Worker42".into(),
            scopes: vec!["classes".into()],
            limit: 20,
            ..Default::default()
        })
        .expect("warm search");
    assert!(warm.stats.cache_hit);
    assert_eq!(warm.data.total, 4);
    assert!(
        warm.stats.elapsed_ms < 200,
        "warm cache query should be sub-200ms, got {}ms",
        warm.stats.elapsed_ms
    );

    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[test]
fn fast_session_cache_lazy_native_and_nonblocking_xrefs() {
    let cache_dir = std::env::temp_dir().join(format!("fe-fast-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_dir);

    let session = ApkSession::from_bytes(fe_fixtures::minimal_valid_apk())
        .expect("open")
        .with_cache_dir(cache_dir.clone());

    // Lazy native listing skips ELF inflation until requested
    let lazy_native = session
        .native(NativeQuery {
            parse_all_metadata: false,
            ..Default::default()
        })
        .expect("lazy native");
    match lazy_native.data {
        NativeResponse::List { libraries } => {
            assert_eq!(libraries.len(), 1);
            assert!(libraries[0].metadata.is_none());
        }
        _ => panic!("expected native list"),
    }

    // Before build_index(), xrefs_if_indexed does not trigger blocking index build
    assert!(!session.is_persistent_index_ready());
    let pre_xref = session
        .xrefs_if_indexed(XRefQuery {
            to_id: Some("com.fe.demo".into()),
            ..Default::default()
        })
        .expect("pre-index xref");
    assert!(pre_xref.partial);
    assert!(!pre_xref.stats.cache_hit);
    assert!(!session.is_persistent_index_ready());

    // Fast DEX index cache hit on repeated classes/inspect calls
    let _ = session.inspect();
    let cls = session
        .classes(ClassesQuery {
            query: Some("ApiClient".into()),
            limit: 10,
            ..Default::default()
        })
        .expect("cached classes");
    assert!(cls.stats.cache_hit);
    assert_eq!(cls.data.total_matched, 1);

    // Explicit build_index() warms SQLite index so xrefs_if_indexed becomes ready
    let built = session.build_index().expect("build index");
    assert!(built.data.indexed);
    assert_eq!(built.data.class_count, 3);
    assert!(session.is_persistent_index_ready());

    let post_xref = session
        .xrefs_if_indexed(XRefQuery {
            to_id: Some("com.fe.demo".into()),
            ..Default::default()
        })
        .expect("post-index xref");
    assert!(!post_xref.partial);
    assert!(post_xref.stats.cache_hit);

    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[test]
fn jadx_style_hierarchical_tree_compacts_packages_and_groups_files() {
    let session = ApkSession::from_bytes(fe_fixtures::minimal_valid_apk()).expect("open");

    let roots = session.tree_children(None, 0, 100);
    let root_ids: Vec<&str> = roots.items.iter().map(|n| n.id.as_str()).collect();
    assert!(root_ids.contains(&"root:source"));
    assert!(root_ids.contains(&"manifest:AndroidManifest.xml"));
    assert!(root_ids.contains(&"root:native"));

    // Expanding `root:source` compacts `com` -> `fe` -> `demo` into `com.fe.demo` (the main app package)
    let src = session.tree_children(Some("root:source"), 0, 100);
    assert_eq!(src.items.len(), 1);
    assert_eq!(src.items[0].id, "pkg:com.fe.demo");
    assert!(src.items[0].is_app_package);
    assert_eq!(src.items[0].child_count, 3);

    // Expanding `pkg:com.fe.demo` yields sub-packages `net` and `ui`
    let demo = session.tree_children(Some("pkg:com.fe.demo"), 0, 100);
    assert!(demo.items.iter().any(|n| n.id == "pkg:com.fe.demo.net"));
    assert!(demo.items.iter().any(|n| n.id == "pkg:com.fe.demo.ui"));
    let ui = session.tree_children(Some("pkg:com.fe.demo.ui"), 0, 100);
    assert!(ui.items.iter().any(|n| {
        n.kind == "class" && n.target.as_deref() == Some("com.fe.demo.ui.MainActivity")
    }));

    // Expanding `root:native` -> `abi:arm64-v8a` -> `libdemo.so`
    let nat = session.tree_children(Some("root:native"), 0, 100);
    assert_eq!(nat.items[0].id, "abi:arm64-v8a");
    let abi = session.tree_children(Some("abi:arm64-v8a"), 0, 100);
    assert_eq!(abi.items[0].label, "libdemo.so");
    assert!(root_ids.contains(&"sign:signatures"));
}

#[test]
fn binary_resource_preview_detects_png_dimensions_and_base64() {
    // Minimal valid PNG header with IHDR width=48, height=32
    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&48u32.to_be_bytes());
    png.extend_from_slice(&32u32.to_be_bytes());
    png.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);

    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated(
        "AndroidManifest.xml",
        &fe_fixtures::sample_manifest_axml(false),
    )
    .add_stored("res/drawable/ic_logo.png", &png)
    .add_stored(
        "assets/payload.bin",
        b"\x00\x01\x02https://fe.demo/secret\x00\xff",
    );

    let session = ApkSession::from_bytes(apk.build()).expect("open");
    let img = session
        .resources(ResourceQuery {
            file: Some("res/drawable/ic_logo.png".into()),
            ..Default::default()
        })
        .expect("read png");
    match img.data {
        ResourceResponse::FileBinary {
            mime,
            media_kind,
            width,
            height,
            data_base64,
            ..
        } => {
            assert_eq!(mime, "image/png");
            assert_eq!(media_kind, "image");
            assert_eq!(width, Some(48));
            assert_eq!(height, Some(32));
            assert!(data_base64.is_some());
        }
        other => panic!("expected FileBinary image, got {other:?}"),
    }

    let bin = session
        .resources(ResourceQuery {
            file: Some("assets/payload.bin".into()),
            ..Default::default()
        })
        .expect("read bin");
    match bin.data {
        ResourceResponse::FileBinary {
            media_kind,
            strings,
            ..
        } => {
            assert_eq!(media_kind, "binary");
            assert!(strings.iter().any(|s| s.contains("https://fe.demo/secret")));
        }
        other => panic!("expected FileBinary, got {other:?}"),
    }
}

#[test]
fn intel_profiling_and_one_click_project_export_work_end_to_end() {
    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated(
        "AndroidManifest.xml",
        &fe_fixtures::sample_manifest_axml(false),
    )
    .add_deflated("resources.arsc", &fe_fixtures::sample_modern_arsc(false))
    .add_stored("classes.dex", &fe_fixtures::sample_primary_dex())
    .add_stored("lib/arm64-v8a/libhermes.so", b"\x7fELFdummy")
    .add_stored("assets/app.json", b"{\"hello\":\"world\"}")
    .add_stored("../evil-zipslip.txt", b"should_be_skipped");

    let session = ApkSession::from_bytes(apk.build()).expect("open");

    let intel = session.analyze_intel();
    assert_eq!(intel.data.package, "com.fe.demo");
    assert!(intel.data.permissions.total > 0);
    assert!(intel.data.sdks.iter().any(
        |s| s.id == "react-native" && s.evidence.iter().any(|e| e.contains("libhermes.so"))
    ));
    assert!(intel.data.features.iter().any(|f| f.id == "hybrid-rn"));

    let out_dir = std::env::temp_dir().join(format!("fe-export-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out_dir);

    // Verify default options export only Java + static resources
    let default_opts = ExportOptions::default();
    assert!(default_opts.export_java);
    assert!(default_opts.export_resources);
    assert!(!default_opts.export_smali);
    assert!(!default_opts.export_components);
    assert!(!default_opts.export_structure);
    assert!(!default_opts.export_native);
    assert!(!default_opts.export_native_binaries);
    assert!(!default_opts.export_strings);
    assert!(!default_opts.export_report);
    assert!(!default_opts.export_audit);
    assert!(!default_opts.export_annotations);

    let mut progress_events: Vec<ExportProgress> = Vec::new();
    let exp = session
        .export_project_with_progress(
            ExportOptions {
                output_dir: out_dir.clone(),
                package_filter: Some("com.fe.demo".into()),
                export_java: true,
                export_smali: true,
                export_resources: true,
                export_components: true,
                export_structure: true,
                export_native: true,
                export_native_binaries: true,
                export_strings: true,
                export_report: true,
                export_audit: true,
                export_annotations: true,
                export_gradle: true,
                apply_annotations: true,
                merge_inner_classes: false,
                ..Default::default()
            },
            |p| progress_events.push(p),
        )
        .expect("export");
    assert!(progress_events.len() >= 3);
    assert!(progress_events.windows(2).all(|w| w[0].percent <= w[1].percent));
    assert_eq!(progress_events.last().map(|p| p.phase.as_str()), Some("done"));
    assert_eq!(progress_events.last().map(|p| p.percent), Some(100));

    assert_eq!(exp.data.java_classes_exported, 2);
    assert_eq!(exp.data.smali_classes_exported, 2);
    assert!(exp.data.decoded_xml_files >= 1);
    assert!(exp.data.components_exported >= 1);
    assert!(exp.data.structure_classes_indexed >= 2);
    assert!(exp.data.native_libs_analyzed >= 1);
    assert!(exp.data.native_binaries_exported >= 1);
    assert!(exp.data.report_generated);
    assert!(exp.data.audit_report_generated);
    assert!(exp.data.gradle_project_generated);
    assert_eq!(exp.data.skipped_unsafe_paths, 1);
    assert!(
        out_dir
            .join("sources/com/fe/demo/ui/MainActivity.java")
            .exists()
    );
    assert!(
        out_dir
            .join("smali/classes/com/fe/demo/ui/MainActivity.smali")
            .exists()
    );
    assert!(out_dir.join("resources/AndroidManifest.xml").exists());
    assert!(out_dir.join("resources/res/values/public.xml").exists());
    assert!(out_dir.join("resources/res/values/strings.xml").exists());
    assert!(out_dir.join("resources/assets/app.json").exists());
    assert!(out_dir.join("gradle-project/settings.gradle").exists());
    assert!(out_dir.join("gradle-project/app/build.gradle").exists());
    assert!(
        out_dir
            .join("gradle-project/app/src/main/AndroidManifest.xml")
            .exists()
    );
    assert!(
        out_dir
            .join("gradle-project/app/src/main/java/com/fe/demo/ui/MainActivity.java")
            .exists()
    );
    assert!(
        out_dir
            .join("gradle-project/app/src/main/res/values/strings.xml")
            .exists()
    );
    assert!(out_dir.join("structure/components.md").exists());
    assert!(out_dir.join("structure/components.json").exists());
    assert!(out_dir.join("structure/apk-structure.md").exists());
    assert!(out_dir.join("structure/apk-structure.json").exists());
    assert!(out_dir.join("structure/class-index.json").exists());
    assert!(out_dir.join("native/native-report.md").exists());
    assert!(out_dir.join("native/elf-metadata.json").exists());
    assert!(out_dir.join("native/libs/arm64-v8a/libhermes.so").exists());
    assert!(out_dir.join("strings/dex-strings.txt").exists());
    assert!(out_dir.join("strings/dex-strings.json").exists());
    assert!(out_dir.join("fe-intel-report.md").exists());
    assert!(out_dir.join("fe-intel-report.json").exists());
    assert!(out_dir.join("fe-security-audit.md").exists());
    assert!(out_dir.join("fe-security-audit.json").exists());
    assert!(out_dir.join("fe-notes.json").exists());
    assert!(!out_dir.parent().unwrap().join("evil-zipslip.txt").exists());

    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn proguard_mapping_and_auto_deobfuscation_reflect_in_decompile() {
    let mut dex = fe_fixtures::SyntheticDexBuilder::new();
    dex.add_class(fe_fixtures::DexClassSpec {
        descriptor: "Lcom/fe/obf/a;".into(),
        super_descriptor: Some("Ljava/lang/Object;".into()),
        interfaces: vec![],
        source_file: Some("OrderManager.kt".into()),
        access_flags: 0x0001,
        fields: vec![fe_fixtures::DexFieldSpec {
            name: "f".into(),
            ty: "I".into(),
            access_flags: 0x0002,
            is_static: false,
        }],
        methods: vec![fe_fixtures::DexMethodSpec {
            name: "x".into(),
            params: vec!["I".into()],
            return_type: "I".into(),
            access_flags: 0x0001,
            is_direct: false,
            insns: vec![0x00d8, 0x0101, 0x000f],
            registers_size: 2,
            ins_size: 2,
            tries_size: 0,
        }],
    })
    .add_class(fe_fixtures::DexClassSpec {
        descriptor: "Lcom/fe/obf/b;".into(),
        super_descriptor: Some("Landroid/app/Activity;".into()),
        interfaces: vec![],
        source_file: Some("SourceFile".into()),
        access_flags: 0x0001,
        fields: vec![],
        methods: vec![],
    });

    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated(
        "AndroidManifest.xml",
        &fe_fixtures::sample_manifest_axml(false),
    )
    .add_stored("classes.dex", &dex.build());

    let cache_dir = std::env::temp_dir().join(format!("fe-deobf-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_dir);

    let session = ApkSession::from_bytes(apk.build())
        .expect("open")
        .with_cache_dir(cache_dir.clone());

    // 1. Heuristic auto-deobfuscation (without mapping.txt)
    let auto = session
        .auto_deobfuscate(Some("com.fe.obf"))
        .expect("auto deobf");
    assert_eq!(auto.data.classes_renamed, 2);
    assert!(
        auto.data
            .sample_mappings
            .iter()
            .any(|(k, v)| k == "com.fe.obf.a" && v == "OrderManager")
    );
    assert!(
        auto.data
            .sample_mappings
            .iter()
            .any(|(k, v)| k == "com.fe.obf.b" && v == "ObfActivity_b")
    );

    let dec_auto = session
        .decompile("com.fe.obf.a", DecompileOptions::default())
        .expect("decompile auto");
    assert!(
        dec_auto
            .data
            .result
            .source_code
            .contains("class OrderManager")
    );

    // 2. ProGuard / R8 mapping.txt import overrides class, method, and field names
    let mapping = "\
# compiler: R8
com.fe.real.CheckoutService -> com.fe.obf.a:
    int totalCents -> f
    10:25:int computeTotal(int) -> x
";
    let imp = session
        .import_proguard_mapping(mapping)
        .expect("import mapping");
    assert_eq!(imp.data.classes_renamed, 1);
    assert_eq!(imp.data.methods_renamed, 1);
    assert_eq!(imp.data.fields_renamed, 1);

    let dec_map = session
        .decompile("com.fe.obf.a", DecompileOptions::default())
        .expect("decompile mapped");
    assert!(
        dec_map
            .data
            .result
            .source_code
            .contains("class CheckoutService"),
        "expected mapped class name:\n{}",
        dec_map.data.result.source_code
    );
    assert!(dec_map.data.result.source_code.contains("int totalCents;"));
    assert!(
        dec_map
            .data
            .result
            .source_code
            .contains("int computeTotal(")
    );

    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[test]
fn security_audit_detects_secrets_endpoints_and_sast_patterns() {
    let mut dex = fe_fixtures::SyntheticDexBuilder::new();
    // `"AES/ECB/PKCS5Padding"` sorts first alphabetically -> string_idx == 0
    dex.add_string("AES/ECB/PKCS5Padding")
        .add_class(fe_fixtures::DexClassSpec {
            descriptor: "Lcom/fe/sec/TrustAll;".into(),
            super_descriptor: Some("Ljava/lang/Object;".into()),
            interfaces: vec!["Ljavax/net/ssl/X509TrustManager;".into()],
            source_file: None,
            access_flags: 0x0001,
            fields: vec![],
            methods: vec![fe_fixtures::DexMethodSpec {
                name: "checkServerTrusted".into(),
                params: vec![],
                return_type: "V".into(),
                access_flags: 0x0001,
                is_direct: false,
                insns: vec![0x000e], // return-void (empty bypass)
                registers_size: 1,
                ins_size: 1,
                tries_size: 0,
            }],
        })
        .add_class(fe_fixtures::DexClassSpec {
            descriptor: "Lcom/fe/sec/WeakCrypto;".into(),
            super_descriptor: Some("Ljava/lang/Object;".into()),
            interfaces: vec![],
            source_file: None,
            access_flags: 0x0001,
            fields: vec![],
            methods: vec![fe_fixtures::DexMethodSpec {
                name: "encrypt".into(),
                params: vec![],
                return_type: "V".into(),
                access_flags: 0x0001,
                is_direct: false,
                insns: vec![0x001a, 0x0000, 0x000e], // const-string v0, string@0; return-void
                registers_size: 1,
                ins_size: 1,
                tries_size: 0,
            }],
        });

    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated(
        "AndroidManifest.xml",
        &fe_fixtures::sample_manifest_axml(false),
    )
    .add_stored("classes.dex", &dex.build())
    .add_stored(
        "assets/config.json",
        "{\"备注\":\"全链路信息https://api.example-corp.cn/v2/订单\",\"awsKey\":\"AKIAIOSFODNN7EXAMPLE\",\"api\":\"http://192.168.1.50:8080/api/v1/login\"}"
            .as_bytes(),
    );

    let session = ApkSession::from_bytes(apk.build()).expect("open");
    let audit = session.run_security_audit();

    assert!(
        audit
            .data
            .secrets
            .iter()
            .any(|s| s.kind == "AWS Access Key ID" && s.value_preview == "AKIAIOSFODNN7EXAMPLE"),
        "expected full unmasked AWS key finding, got: {:?}",
        audit.data.secrets
    );
    assert!(
        audit
            .data
            .endpoints
            .iter()
            .any(|e| { e.url == "http://192.168.1.50:8080/api/v1/login" && e.risk == "high" }),
        "expected high-risk internal endpoint, got: {:?}",
        audit.data.endpoints
    );
    assert!(
        audit
            .data
            .code_findings
            .iter()
            .any(|c| c.id == "ssl-empty-trust-manager" && c.class_name == "com.fe.sec.TrustAll"),
        "expected empty X509TrustManager finding, got: {:?}",
        audit.data.code_findings
    );
    assert!(
        audit
            .data
            .code_findings
            .iter()
            .any(|c| c.id == "crypto-weak-cipher" && c.class_name == "com.fe.sec.WeakCrypto"),
        "expected weak cipher finding, got: {:?}",
        audit.data.code_findings
    );
}

#[test]
fn knowledge_base_audit_detects_fileprovider_nsc_rn_bundle_and_reachability() {
    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated(
        "AndroidManifest.xml",
        &fe_fixtures::sample_manifest_axml(false),
    )
    .add_deflated("resources.arsc", &fe_fixtures::sample_modern_arsc(false))
    .add_stored("classes.dex", &fe_fixtures::sample_primary_dex())
    .add_stored(
        "res/xml/file_paths.xml",
        br#"<?xml version="1.0" encoding="utf-8"?><paths><root-path name="root" path="." /></paths>"#,
    )
    .add_stored(
        "res/xml/network_security_config.xml",
        br#"<?xml version="1.0" encoding="utf-8"?><network-security-config><base-config cleartextTrafficPermitted="true"><trust-anchors><certificates src="user" /></trust-anchors></base-config></network-security-config>"#,
    )
    .add_stored(
        "assets/index.android.bundle",
        br#"var cfg = { key: "LTAI5tAbCdEf1234567890", api: "https://staging.corp-demo.cn/v1" };"#,
    );

    let cache_dir = std::env::temp_dir().join(format!("fe-kb-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_dir);

    let session = ApkSession::from_bytes(apk.build())
        .expect("open")
        .with_cache_dir(cache_dir.clone());
    let _ = session.build_index().expect("build index");

    let audit = session.run_security_audit();
    assert!(audit.data.reachability_indexed);
    assert!(
        audit
            .data
            .code_findings
            .iter()
            .any(|c| c.id == "fileprovider-root-path" && c.reachability == "config"),
        "expected fileprovider-root-path, got: {:?}",
        audit.data.code_findings
    );
    assert!(
        audit
            .data
            .code_findings
            .iter()
            .any(|c| c.id == "nsc-trust-user-ca" && c.reachability == "config"),
        "expected nsc-trust-user-ca"
    );
    assert!(
        audit
            .data
            .code_findings
            .iter()
            .any(|c| c.id == "nsc-cleartext" && c.reachability == "config"),
        "expected nsc-cleartext"
    );
    assert!(
        audit
            .data
            .secrets
            .iter()
            .any(|s| s.kind == "阿里云 AccessKey ID"
                && s.location == "assets/index.android.bundle"),
        "expected Aliyun key from RN bundle, got: {:?}",
        audit.data.secrets
    );
    assert!(
        audit
            .data
            .attack_surface
            .iter()
            .any(|l| l.kind == "rn_bundle"),
        "expected RN bundle attack surface lead"
    );
    assert!(
        audit
            .data
            .attack_surface
            .iter()
            .any(|l| l.kind == "deeplink_browsable" || l.kind == "exported_provider"),
        "expected manifest attack surface leads, got: {:?}",
        audit.data.attack_surface
    );

    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[test]
fn custom_param_local_renames_line_comments_notes_sync_hierarchy_strings_and_diff() {
    let mut dex_v1 = fe_fixtures::SyntheticDexBuilder::new();
    dex_v1
        .add_string("https://api.fe-demo.cn/v1/login")
        .add_string("用户登录失败")
        .add_class(fe_fixtures::DexClassSpec {
            descriptor: "Lcom/fe/demo/BaseWorker;".into(),
            super_descriptor: Some("Ljava/lang/Object;".into()),
            interfaces: vec!["Ljava/lang/Runnable;".into()],
            source_file: Some("BaseWorker.java".into()),
            access_flags: 0x0001,
            fields: vec![],
            methods: vec![fe_fixtures::DexMethodSpec {
                name: "calc".into(),
                params: vec!["I".into()],
                return_type: "I".into(),
                access_flags: 0x0001,
                is_direct: false,
                insns: vec![0x00d8, 0x0101, 0x000f], // add-int/lit8 v0, v1, 1; return v0
                registers_size: 2,
                ins_size: 2,
                tries_size: 0,
            }],
        })
        .add_class(fe_fixtures::DexClassSpec {
            descriptor: "Lcom/fe/demo/SubWorker;".into(),
            super_descriptor: Some("Lcom/fe/demo/BaseWorker;".into()),
            interfaces: vec![],
            source_file: Some("SubWorker.java".into()),
            access_flags: 0x0001,
            fields: vec![],
            methods: vec![],
        });

    let mut apk_v1 = fe_fixtures::SyntheticApkBuilder::new();
    apk_v1
        .add_deflated(
            "AndroidManifest.xml",
            &fe_fixtures::sample_manifest_axml(false),
        )
        .add_stored("classes.dex", &dex_v1.build());

    let mut dex_v2 = fe_fixtures::SyntheticDexBuilder::new();
    dex_v2
        .add_class(fe_fixtures::DexClassSpec {
            descriptor: "Lcom/fe/demo/BaseWorker;".into(),
            super_descriptor: Some("Ljava/lang/Object;".into()),
            interfaces: vec!["Ljava/lang/Runnable;".into()],
            source_file: Some("BaseWorker.java".into()),
            access_flags: 0x0001,
            fields: vec![],
            methods: vec![fe_fixtures::DexMethodSpec {
                name: "calc".into(),
                params: vec!["I".into()],
                return_type: "I".into(),
                access_flags: 0x0001,
                is_direct: false,
                insns: vec![0x00d8, 0x0201, 0x000f], // add-int/lit8 v0, v1, 2; return v0 (modified!)
                registers_size: 2,
                ins_size: 2,
                tries_size: 0,
            }],
        })
        .add_class(fe_fixtures::DexClassSpec {
            descriptor: "Lcom/fe/demo/NewHelper;".into(),
            super_descriptor: Some("Ljava/lang/Object;".into()),
            interfaces: vec![],
            source_file: None,
            access_flags: 0x0001,
            fields: vec![],
            methods: vec![],
        });

    let mut apk_v2 = fe_fixtures::SyntheticApkBuilder::new();
    apk_v2
        .add_deflated(
            "AndroidManifest.xml",
            &fe_fixtures::sample_manifest_axml(false),
        )
        .add_stored("classes.dex", &dex_v2.build());

    let cache_dir = std::env::temp_dir().join(format!("fe-all5-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_dir);

    let s1 = ApkSession::from_bytes(apk_v1.build())
        .expect("open v1")
        .with_cache_dir(cache_dir.clone());
    let s2 = ApkSession::from_bytes(apk_v2.build())
        .expect("open v2")
        .with_cache_dir(cache_dir.clone());

    // 1. Custom parameter rename + line comment + JSON export/import roundtrip
    let mid = "method:com.fe.demo.BaseWorker#calc(int):int";
    s1.annotate(AnnotateAction::Upsert {
        canonical_id: format!("param:{mid}#0"),
        kind: "rename".into(),
        key: "alias".into(),
        value: "userId".into(),
        author: "gui".into(),
    })
    .expect("param rename");
    s1.annotate(AnnotateAction::Upsert {
        canonical_id: "line:com.fe.demo.BaseWorker#3".into(),
        kind: "comment".into(),
        key: "note".into(),
        value: "核心计算逻辑".into(),
        author: "gui".into(),
    })
    .expect("line comment");

    let dec = s1
        .decompile("com.fe.demo.BaseWorker", DecompileOptions::default())
        .expect("decompile");
    assert!(
        dec.data.result.source_code.contains("int userId"),
        "expected custom param name:\n{}",
        dec.data.result.source_code
    );
    assert!(
        dec.data
            .result
            .source_code
            .contains("// [note] 核心计算逻辑"),
        "expected inline line comment:\n{}",
        dec.data.result.source_code
    );

    let exported_json =
        serde_json::to_string(&s1.export_annotations_bundle().expect("export")).expect("json");
    let imported_cnt = s2
        .import_annotations_bundle(&exported_json)
        .expect("import");
    assert_eq!(imported_cnt, 2);

    // 2. Type Hierarchy (subclasses + interface implementors)
    let h_base = s1
        .type_hierarchy("com.fe.demo.BaseWorker")
        .expect("hierarchy");
    assert!(
        h_base
            .data
            .subclasses
            .iter()
            .any(|n| n.class_name == "com.fe.demo.SubWorker")
    );
    let h_run = s1
        .type_hierarchy("java.lang.Runnable")
        .expect("runnable impls");
    assert!(
        h_run
            .data
            .implementations
            .iter()
            .any(|n| n.class_name == "com.fe.demo.BaseWorker")
    );

    // 3. Strings Browser (Chinese filter + wildcard pattern + binary metadata filtered out)
    let cn_strs = s1.browse_strings("", "chinese", 4, 0, 50);
    assert!(cn_strs.data.items.iter().any(|s| s.value == "用户登录失败"));
    assert!(
        s1.browse_strings("", "all", 4, 0, 100)
            .data
            .items
            .iter()
            .all(|s| !s
                .value
                .chars()
                .any(|c| (c as u32) < 0x20 && !matches!(c, '\n' | '\r' | '\t')))
    );
    let pat_strs = s1.browse_strings("^https://*login$", "all", 4, 0, 50);
    assert!(
        pat_strs
            .data
            .items
            .iter()
            .any(|s| s.value == "https://api.fe-demo.cn/v1/login")
    );

    // 4. Dual-APK Static Diff + Line-level Java Source Diff
    let diff = s1.diff_with(&s2, false);
    assert!(
        diff.data
            .code
            .added_classes
            .contains(&"com.fe.demo.NewHelper".to_string())
    );
    assert!(
        diff.data
            .code
            .removed_classes
            .contains(&"com.fe.demo.SubWorker".to_string())
    );
    let src_diff = s1
        .diff_class_source(&s2, "com.fe.demo.BaseWorker")
        .expect("class source diff");
    assert!(src_diff.data.added_lines > 0 && src_diff.data.removed_lines > 0);

    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[test]
fn standalone_dex_session_and_parallel_java_code_search_work() {
    let dex_bytes = fe_fixtures::sample_bytecode_dex();
    let dex_path =
        std::env::temp_dir().join(format!("fe-standalone-{}.dex", std::process::id()));
    std::fs::write(&dex_path, &dex_bytes).unwrap();
    let session = ApkSession::open(&dex_path).expect("open standalone .dex");

    let insp = session.inspect();
    assert_eq!(insp.data.dex_files.len(), 1);
    assert!(insp.data.total_class_count >= 1);

    // Low-memory parallel decompiled Java source search (`scopes: ["code"]`)
    let hits = session
        .search(SearchQuery {
            query: "for (;".into(),
            scopes: vec!["code".into()],
            limit: 20,
            ..Default::default()
        })
        .expect("code search");
    assert!(
        !hits.data.hits.is_empty(),
        "expected decompiled Java code search to find structured for-loop"
    );
    assert_eq!(hits.data.hits[0].scope, "code");
    assert!(hits.data.hits[0].canonical_id.contains("#L"));

    let _ = std::fs::remove_file(&dex_path);
}

#[test]
fn stage0_packers_four_sast_rules_xbridge_and_il2cpp_work_end_to_end() {
    let smali_gate = r#"
.class public Lcom/kb/UrlGate;
.super Ljava/lang/Object;

.method public isAllowed(Ljava/lang/String;)Z
.registers 3
const-string v0, "https://pay.vendor.cn"
invoke-virtual {p1, v0}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
move-result v0
return v0
.end method

.method public checkScheme(Landroid/net/Uri;)Z
.registers 4
invoke-virtual {p1}, Landroid/net/Uri;->getScheme()Ljava/lang/String;
move-result-object v0
const-string v1, "https"
invoke-virtual {v1, v0}, Ljava/lang/String;->equalsIgnoreCase(Ljava/lang/String;)Z
move-result v0
if-nez v0, :host_chk
const/4 v0, 0x1
return v0
:host_chk
invoke-virtual {p1}, Landroid/net/Uri;->getHost()Ljava/lang/String;
move-result-object v0
const-string v1, "pay.vendor.cn"
invoke-virtual {v1, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
move-result v0
return v0
.end method
"#;
    let smali_web = r#"
.class public Lcom/kb/DynamicWebClient;
.super Landroid/webkit/WebViewClient;

.method public onPageStarted(Landroid/webkit/WebView;Ljava/lang/String;Landroid/graphics/Bitmap;)V
.registers 5
const-string v0, "JsHost"
invoke-virtual {p1, p0, v0}, Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V
return-void
.end method
"#;
    let smali_aidl = r#"
.class public Lcom/kb/SecretBinderImpl;
.super Lcom/kb/ISecretService$Stub;

.method public constructor <init>()V
.registers 1
invoke-direct {p0}, Lcom/kb/ISecretService$Stub;-><init>()V
return-void
.end method

.method public fetchToken()Ljava/lang/String;
.registers 2
const-string v0, "tok"
return-object v0
.end method
"#;
    let smali_xbridge = r#"
.class public abstract Lcom/kb/AbstractOpenBridge;
.super Ljava/lang/Object;
.field public final name:Ljava/lang/String;
.field public final access:Lcom/demo/bridge/IDynamicBridgeMethod$Access;

.method public constructor <init>()V
.registers 2
invoke-direct {p0}, Ljava/lang/Object;-><init>()V
const-string v0, "x.openPay"
iput-object v0, p0, Lcom/kb/AbstractOpenBridge;->name:Ljava/lang/String;
sget-object v0, Lcom/demo/bridge/IDynamicBridgeMethod$Access;->PUBLIC:Lcom/demo/bridge/IDynamicBridgeMethod$Access;
iput-object v0, p0, Lcom/kb/AbstractOpenBridge;->access:Lcom/demo/bridge/IDynamicBridgeMethod$Access;
return-void
.end method
"#;
    let asm = dex_core::assemble_smali_to_dex(&[
        smali_gate,
        smali_web,
        smali_aidl,
        smali_xbridge,
    ])
    .expect("assemble kb smali");

    // Build minimal synthetic Unity global-metadata.dat (v29)
    let mut meta = vec![0u8; 0x100];
    let str_off = meta.len() as u32;
    let mut soffs = Vec::new();
    for s in ["", "Game.Bridge", "DeepLinkDispatcher", "HandleOpenUrl"] {
        soffs.push((meta.len() as u32) - str_off);
        meta.extend_from_slice(s.as_bytes());
        meta.push(0);
    }
    let str_size = (meta.len() as u32) - str_off;

    let lit_data_off = meta.len() as u32;
    let lits = [
        "https://dev.game-api.internal/login",
        "SHOW_STORE_WEBVIEW",
        "LTAI5tAbCdEfGh1234567890",
    ];
    let mut lspans = Vec::new();
    for s in lits {
        let idx = (meta.len() as u32) - lit_data_off;
        meta.extend_from_slice(s.as_bytes());
        lspans.push((s.len() as u32, idx));
    }
    let lit_data_size = (meta.len() as u32) - lit_data_off;
    while !meta.len().is_multiple_of(4) {
        meta.push(0);
    }
    let lit_off = meta.len() as u32;
    for &(len, idx) in &lspans {
        meta.extend_from_slice(&len.to_le_bytes());
        meta.extend_from_slice(&idx.to_le_bytes());
    }
    let lit_size = (meta.len() as u32) - lit_off;

    let td_off = meta.len() as u32;
    let mut td = [0u8; 88];
    td[0..4].copy_from_slice(&soffs[2].to_le_bytes());
    td[4..8].copy_from_slice(&soffs[1].to_le_bytes());
    td[80..84].copy_from_slice(&0x0200_0001u32.to_le_bytes());
    meta.extend_from_slice(&td);
    let td_size = 88u32;

    let md_off = meta.len() as u32;
    let mut md = [0u8; 32];
    md[0..4].copy_from_slice(&soffs[3].to_le_bytes());
    md[4..8].copy_from_slice(&0u32.to_le_bytes());
    md[20..24].copy_from_slice(&0x0600_0001u32.to_le_bytes());
    md[30..32].copy_from_slice(&1u16.to_le_bytes());
    meta.extend_from_slice(&md);
    let md_size = 32u32;

    let w32 = |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    w32(&mut meta, 0x00, 0xFAB1_1BAF);
    w32(&mut meta, 0x04, 29);
    w32(&mut meta, 0x08, lit_off);
    w32(&mut meta, 0x0C, lit_size);
    w32(&mut meta, 0x10, lit_data_off);
    w32(&mut meta, 0x14, lit_data_size);
    w32(&mut meta, 0x18, str_off);
    w32(&mut meta, 0x1C, str_size);
    w32(&mut meta, 0x30, md_off);
    w32(&mut meta, 0x34, md_size);
    w32(&mut meta, 0xA0, td_off);
    w32(&mut meta, 0xA4, td_size);

    let cordova_js =
        b"var API = 'https://staging.cordova-app.cn/api'; var key = 'AKIA1234567890ABCDEF';";
    let xamarin_blob = b"XABA\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated(
        "AndroidManifest.xml",
        &fe_fixtures::sample_manifest_axml(false),
    )
    .add_stored("classes.dex", &asm.dex_bytes)
    .add_stored("lib/arm64-v8a/libSecShell.so", b"\x7fELF")
    .add_stored("lib/arm64-v8a/libsscronet.so", b"\x7fELF")
    .add_stored("lib/arm64-v8a/libMSDKPIXCore.so", b"\x7fELF")
    .add_stored("assets/www/cordova.js", b"window.cordova = {};")
    .add_stored("assets/www/app.js", cordova_js)
    .add_stored("assemblies/assemblies.blob", xamarin_blob)
    .add_stored(
        "assets/bin/Data/Managed/Metadata/global-metadata.dat",
        &meta,
    );

    let session = ApkSession::from_bytes(apk.build()).expect("open synthetic kb apk");

    // 1. Stage 0 Intel: Bangcle + Cordova + Xamarin + Unity + TTNet + MSDK + carrier-first warning
    let intel = session.analyze_intel();
    let sdk_ids: Vec<&str> = intel.data.sdks.iter().map(|s| s.id.as_str()).collect();
    for expected in [
        "packer-bangcle",
        "cordova",
        "xamarin",
        "unity",
        "bytedance-ttnet",
        "tencent-msdk",
    ] {
        assert!(sdk_ids.contains(&expected), "missing sdk {expected} in {sdk_ids:?}");
    }
    assert!(
        intel
            .data
            .features
            .iter()
            .any(|f| f.id == "app-hardening" && f.summary.contains("业务载体先行")),
        "expected carrier-first advice when whole packer + cross-platform carrier coexist"
    );

    // 2. Security Audit: 4 new rules + XBridge matrix + Cordova/Xamarin/IL2CPP leads & secrets
    let audit = session.run_security_audit();
    let rule_ids: Vec<&str> = audit
        .data
        .code_findings
        .iter()
        .map(|c| c.id.as_str())
        .collect();
    for r in [
        "webview-url-startswith-gate",
        "webview-non-http-scheme-bypass",
        "webview-dynamic-jsbridge-race",
        "aidl-stub-missing-uid-check",
    ] {
        assert!(rule_ids.contains(&r), "missing rule {r} in {rule_ids:?}");
    }
    let lead_kinds: Vec<&str> = audit
        .data
        .attack_surface
        .iter()
        .map(|l| l.kind.as_str())
        .collect();
    for lk in [
        "xbridge_matrix",
        "xbridge_method",
        "cordova_carrier",
        "xamarin_carrier",
        "il2cpp_metadata",
    ] {
        assert!(lead_kinds.contains(&lk), "missing lead kind {lk} in {lead_kinds:?}");
    }
    assert!(
        audit
            .data
            .secrets
            .iter()
            .any(|s| s.location.contains("assets/www/app.js") && s.value_preview.contains("AKIA1234567890ABCDEF")),
        "expected Cordova JS secret"
    );
    assert!(
        audit
            .data
            .secrets
            .iter()
            .any(|s| s.location.contains("global-metadata.dat") && s.value_preview.contains("LTAI5tAbCdEfGh1234567890")),
        "expected Unity global-metadata.dat secret"
    );

    // 3. Unity IL2CPP direct query
    let il = session.il2cpp_metadata(Il2CppQuery {
        query: Some("OpenUrl".into()),
        kind: Some("methods".into()),
        limit: 50,
    });
    assert!(il.data.present);
    assert_eq!(il.data.version, Some(29));
    assert_eq!(il.data.methods.len(), 1);
    assert_eq!(il.data.methods[0].full_name, "Game.Bridge.DeepLinkDispatcher::HandleOpenUrl");
    assert_eq!(il.data.total_commands, 1);
}

#[test]
fn protection_profile_detects_packer_and_all_six_anti_analysis_controls() {
    let smali_guard = r#"
.class public Lcom/demo/sec/EnvGuard;
.super Ljava/lang/Object;

.method public static checkAll(Landroid/content/pm/SigningInfo;)Z
.registers 3
invoke-static {}, Landroid/os/Debug;->isDebuggerConnected()Z
move-result v0
invoke-static {}, Landroid/net/Proxy;->getDefaultHost()Ljava/lang/String;
move-result-object v1
invoke-virtual {p0}, Landroid/content/pm/SigningInfo;->getApkContentsSigners()[Landroid/content/pm/Signature;
const-string v1, "/dev/qemu_pipe"
const-string v1, "/system/xbin/su"
const-string v1, "com.topjohnwu.magisk"
const-string v1, "frida-server"
const-string v1, "de.robv.android.xposed.XposedBridge"
const-string v1, "http.proxyHost"
const-string v1, "META-INF/CERT.RSA"
return v0
.end method
"#;
    let smali_root = r#"
.class public Lcom/demo/sec/RootChecker;
.super Ljava/lang/Object;
.method public static ok()Z
.registers 1
const/4 v0, 0x0
return v0
.end method
"#;
    let smali_emu = r#"
.class public Lcom/demo/sec/EmulatorDetector;
.super Ljava/lang/Object;
.method public static ok()Z
.registers 1
const/4 v0, 0x0
return v0
.end method
"#;
    let asm = dex_core::assemble_smali_to_dex(&[smali_guard, smali_root, smali_emu])
        .expect("assemble protection test smali");

    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated(
        "AndroidManifest.xml",
        &fe_fixtures::sample_manifest_axml(false),
    )
    .add_stored("classes.dex", &asm.dex_bytes)
    .add_stored("lib/arm64-v8a/libSecShell.so", b"\x7fELF")
    .add_stored(
        "lib/arm64-v8a/libSafeEnv.so",
        b"\x7fELF\x00ptrace\x00TracerPid\x00frida-agent\x00",
    );

    let session = ApkSession::from_bytes(apk.build()).expect("open protected apk");
    let intel = session.analyze_intel();
    let prot = &intel.data.protection;

    assert!(prot.is_packed);
    assert_eq!(prot.packer_kind, "whole_packer");
    assert!(prot.packer_label.contains("梆梆加固"));
    assert_eq!(prot.packers.len(), 1);
    assert_eq!(prot.checks.len(), 6);

    for id in [
        "anti_debug",
        "anti_emulator",
        "root_detect",
        "anti_hook",
        "anti_tamper",
        "anti_proxy",
    ] {
        let item = prot
            .checks
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("missing check {id}"));
        assert!(item.detected, "expected {id} detected");
        assert_eq!(item.confidence, "高", "expected high confidence for {id}");
        assert!(!item.evidence.is_empty(), "expected evidence for {id}");
    }

    let dbg = prot.checks.iter().find(|c| c.id == "anti_debug").unwrap();
    assert!(dbg
        .native_libs
        .iter()
        .any(|n| n.ends_with("libSafeEnv.so")));
    let root = prot.checks.iter().find(|c| c.id == "root_detect").unwrap();
    assert!(root
        .sample_classes
        .contains(&"com.demo.sec.RootChecker".to_string()));
    let emu = prot.checks.iter().find(|c| c.id == "anti_emulator").unwrap();
    assert!(emu
        .sample_classes
        .contains(&"com.demo.sec.EmulatorDetector".to_string()));

    let md = render_intel_markdown(&intel.data, &intel.apk_sha256);
    assert!(md.contains("加固壳与反分析防护画像"));
    assert!(md.contains("梆梆加固"));
    assert!(md.contains("反调试检测"));
    assert!(md.contains("反虚拟机 / 模拟器检测"));
    assert!(md.contains("Root 环境检测"));
}

#[test]
fn protection_profile_clean_unpacked_apk_has_no_false_positives() {
    let smali_clean = r#"
.class public Lcom/example/app/HelloMain;
.super Ljava/lang/Object;

.method public static greet()Ljava/lang/String;
.registers 1
const-string v0, "Hello World"
return-object v0
.end method
"#;
    let asm = dex_core::assemble_smali_to_dex(&[smali_clean]).expect("assemble clean smali");

    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated(
        "AndroidManifest.xml",
        &fe_fixtures::sample_manifest_axml(false),
    )
    .add_stored("classes.dex", &asm.dex_bytes)
    // Auxiliary risk-control SDK should NOT trigger whole-APK packer false positive
    .add_stored("lib/arm64-v8a/libzxprotect.so", b"\x7fELF\x00benign\x00");

    let session = ApkSession::from_bytes(apk.build()).expect("open clean apk");
    let intel = session.analyze_intel();
    let prot = &intel.data.protection;

    assert!(!prot.is_packed, "clean APK should not be flagged as packed");
    assert_eq!(prot.packer_kind, "none");
    assert!(prot.packers.is_empty());
    assert!(prot
        .hardening_sdks
        .iter()
        .any(|s| s.contains("卓信安全")));
    for item in &prot.checks {
        assert!(
            !item.detected,
            "unexpected false positive on clean APK for {}: {:?}",
            item.id, item.evidence
        );
        assert_eq!(item.confidence, "未检出");
    }
}

#[test]
fn benchmark_shortcomings_end_to_end_xref_shorthand_secrets_local_server_and_deep_reachability() {
    // Exported MainActivity (`com.fe.demo.ui.MainActivity` in `sample_manifest_axml`)
    // -> instantiates `Worker$1` (separate outer class, so outer-class shortcut cannot cheat!)
    // -> `Worker$1#run()` -> Mid1 -> Mid2 -> Mid3 -> CryptoSink (5 hops + `$` `<init>` lambda bridge!)
    let smali_main = r#"
.class public Lcom/fe/demo/ui/MainActivity;
.super Landroid/app/Activity;

.method public onCreate()V
.registers 2
new-instance v0, Lcom/fe/demo/Worker$1;
invoke-direct {v0}, Lcom/fe/demo/Worker$1;-><init>()V
return-void
.end method
"#;
    let smali_lambda = r#"
.class public Lcom/fe/demo/Worker$1;
.super Ljava/lang/Object;

.method public constructor <init>()V
.registers 1
invoke-direct {p0}, Ljava/lang/Object;-><init>()V
return-void
.end method

.method public run()V
.registers 1
invoke-static {}, Lcom/fe/demo/Mid1;->step1()V
return-void
.end method
"#;
    let smali_mid1 = r#"
.class public Lcom/fe/demo/Mid1;
.super Ljava/lang/Object;

.method public static step1()V
.registers 1
invoke-static {}, Lcom/fe/demo/Mid2;->step2()V
return-void
.end method
"#;
    let smali_mid2 = r#"
.class public Lcom/fe/demo/Mid2;
.super Ljava/lang/Object;

.method public static step2()V
.registers 1
invoke-static {}, Lcom/fe/demo/Mid3;->step3()V
return-void
.end method
"#;
    let smali_mid3 = r#"
.class public Lcom/fe/demo/Mid3;
.super Ljava/lang/Object;

.method public static step3()V
.registers 2
const-string v0, "intent:#Intent;end"
const/4 v1, 0x1
invoke-static {v0, v1}, Landroid/content/Intent;->parseUri(Ljava/lang/String;I)Landroid/content/Intent;
invoke-static {}, Lcom/fe/demo/CryptoSink;->encrypt()[B
return-void
.end method
"#;
    let smali_sink = r#"
.class public Lcom/fe/demo/CryptoSink;
.super Ljava/lang/Object;

.method public static encrypt()[B
.registers 4
const-string v0, "2b72cc3d11223344"
invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B
move-result-object v0
const-string v1, "AES"
new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
invoke-direct {v2, v0, v1}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
return-object v0
.end method
"#;
    let smali_local_srv = r#"
.class public Lcom/fe/demo/P2pHttpServer;
.super Lfi/iki/elonen/NanoHTTPD;

.method public listen()V
.registers 3
const/16 v0, 0x22b8
new-instance v1, Ljava/net/ServerSocket;
invoke-direct {v1, v0}, Ljava/net/ServerSocket;-><init>(I)V
const-string v0, "http://127.0.0.1:8888/localserver.m4s"
return-void
.end method
"#;

    let asm = dex_core::assemble_smali_to_dex(&[
        smali_main,
        smali_lambda,
        smali_mid1,
        smali_mid2,
        smali_mid3,
        smali_sink,
        smali_local_srv,
    ])
    .expect("assemble e2e smali");

    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated(
        "AndroidManifest.xml",
        &fe_fixtures::sample_manifest_axml(false),
    )
    .add_stored("classes.dex", &asm.dex_bytes);

    let cache = std::env::temp_dir().join(format!(
        "fe-benchmark-shortcomings-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&cache);
    let session = ApkSession::from_bytes(apk.build())
        .expect("open synthetic apk")
        .with_cache_dir(cache.clone());
    session.build_index().expect("build sqlite index");

    // 1. Shortcoming #6: xref & callgraph shorthand (`method:pkg.Cls#m`, `Cls#m`, `Cls.m`) + suggestions
    let xr_prefixed_short = session
        .xrefs(XRefQuery {
            to_id: Some("method:android.content.Intent#parseUri".into()),
            from_id: None,
            kind: Some("call".into()),
            limit: 50,
        })
        .expect("xref prefixed short");
    assert_eq!(
        xr_prefixed_short.data.total, 1,
        "method:android.content.Intent#parseUri without full signature must still resolve!"
    );
    assert!(
        xr_prefixed_short
            .data
            .resolved_targets
            .iter()
            .any(|t| t.contains("Intent#parseUri(java.lang.String,int):android.content.Intent")),
        "expected resolved_targets to carry canonical overload"
    );

    let xr_dot_short = session
        .xrefs(XRefQuery {
            to_id: Some("Intent.parseUri".into()),
            from_id: None,
            kind: None,
            limit: 50,
        })
        .expect("xref dot short");
    assert_eq!(xr_dot_short.data.total, 1);

    let cg_short = session
        .callgraph("CryptoSink.encrypt", 5, "callers")
        .expect("callgraph short");
    assert!(
        !cg_short.data.edges.is_empty(),
        "callgraph shorthand `CryptoSink.encrypt` must resolve callers: {:?}",
        cg_short.data
    );

    let xr_typo = session
        .xrefs(XRefQuery {
            to_id: Some("Intent#parseUriMissing".into()),
            from_id: None,
            kind: None,
            limit: 10,
        })
        .expect("xref typo");
    assert_eq!(xr_typo.data.total, 0);
    // Searching a close token returns suggestions instead of silent empty confusion
    let xr_hint = session
        .xrefs(XRefQuery {
            to_id: Some("NoSuchCls#parseUri".into()),
            from_id: None,
            kind: None,
            limit: 10,
        })
        .expect("xref hint");
    assert!(
        xr_hint.data.suggestions.iter().any(|s| s.contains("parseUri")),
        "expected helpful symbol suggestions on miss: {:?}",
        xr_hint.data.suggestions
    );

    // 2. Shortcomings #3, #4, #5: audit secrets + local_server lead + 5-hop + `$` lambda-bridged reachability!
    let audit = session.run_security_audit();
    assert!(
        audit
            .data
            .secrets
            .iter()
            .any(|s| s.value_preview == "2b72cc3d11223344"),
        "hardcoded AES key must appear in report.secrets: {:?}",
        audit.data.secrets
    );
    assert!(
        audit
            .data
            .attack_surface
            .iter()
            .any(|l| l.kind == "local_server" && l.class_name.as_deref() == Some("com.fe.demo.P2pHttpServer")),
        "local server listening surface must appear in attack_surface: {:?}",
        audit.data.attack_surface
    );
    let crypto_finding = audit
        .data
        .code_findings
        .iter()
        .find(|f| f.id == "crypto-hardcoded-key")
        .expect("expected crypto-hardcoded-key finding");
    assert_eq!(
        crypto_finding.reachability, "exposed",
        "5-hop path through MainActivity -> MainActivity$1 (lambda bridge) -> Mid1..3 -> CryptoSink must reach `exposed`: {:?}",
        crypto_finding.entry_path
    );
    assert!(
        crypto_finding
            .entry_path
            .as_deref()
            .is_some_and(|p| p.contains("MainActivity") && p.contains("Lambda")),
        "expected entry_path to report MainActivity and lambda bridge: {:?}",
        crypto_finding.entry_path
    );

    let _ = std::fs::remove_dir_all(&cache);
}

#[test]
fn multidex_search_interfaces_missing_method_audit_and_no_ghost_dirs() {
    // DEX 1: BaseWebView + inner class BaseWebView$a#shouldInterceptRequest + zr8 interface + as8 + AccountDb + DemoWebView
    let smali_dex1_base = r#"
.class public Lcom/example/forum/BaseWebView;
.super Ljava/lang/Object;

.method public initView()V
.registers 1
return-void
.end method
"#;
    let smali_dex1_inner = r#"
.class public Lcom/example/forum/BaseWebView$a;
.super Ljava/lang/Object;

.method public shouldInterceptRequest(Ljava/lang/String;)Landroid/webkit/WebResourceResponse;
.registers 2
const/4 v0, 0x0
return-object v0
.end method
"#;
    let smali_dex1_iface = r#"
.class public interface abstract Lcom/example/forum/zr8;
.super Ljava/lang/Object;
"#;
    let smali_dex1_as8 = r#"
.class public Lcom/example/forum/as8;
.super Ljava/lang/Object;

.field public a:Lcom/example/forum/zr8;

.method public f(Ljava/lang/String;)Landroid/webkit/WebResourceResponse;
.registers 6
new-instance v0, Ljava/io/File;
invoke-direct {v0, p1}, Ljava/io/File;-><init>(Ljava/lang/String;)V
new-instance v1, Ljava/io/FileInputStream;
invoke-direct {v1, v0}, Ljava/io/FileInputStream;-><init>(Ljava/io/File;)V
const-string v2, "text/plain"
const-string v3, "UTF-8"
new-instance v4, Landroid/webkit/WebResourceResponse;
invoke-direct {v4, v2, v3, v1}, Landroid/webkit/WebResourceResponse;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/io/InputStream;)V
return-object v4
.end method
"#;
    let smali_dex1_as8_d = r#"
.class public Lcom/example/forum/as8$d;
.super Ljava/lang/Object;

.method public constructor <init>()V
.registers 1
invoke-direct {p0}, Ljava/lang/Object;-><init>()V
return-void
.end method
"#;
    let smali_dex1_account = r#"
.class public Lcom/example/forum/AccountDb;
.super Ljava/lang/Object;

.method public save(Landroid/database/sqlite/SQLiteDatabase;Ljava/lang/String;Ljava/lang/String;)V
.registers 8
new-instance v0, Landroid/content/ContentValues;
invoke-direct {v0}, Landroid/content/ContentValues;-><init>()V
const-string v1, "session_token"
invoke-virtual {v0, v1, p2}, Landroid/content/ContentValues;->put(Ljava/lang/String;Ljava/lang/String;)V
const-string v2, "login_token"
invoke-virtual {v0, v2, p3}, Landroid/content/ContentValues;->put(Ljava/lang/String;Ljava/lang/String;)V
const-string v3, "accounts"
const/4 v4, 0x0
invoke-virtual {p1, v3, v4, v0}, Landroid/database/sqlite/SQLiteDatabase;->insert(Ljava/lang/String;Ljava/lang/String;Landroid/content/ContentValues;)J
return-void
.end method
"#;
    let smali_dex1_tb = r#"
.class public Lcom/example/forum/DemoWebView;
.super Ljava/lang/Object;

.method public open()Ljava/lang/String;
.registers 2
const-string v0, "demowebview"
return-object v0
.end method
"#;
    let dex1 = dex_core::assemble_smali_to_dex(&[
        smali_dex1_base,
        smali_dex1_inner,
        smali_dex1_iface,
        smali_dex1_as8,
        smali_dex1_as8_d,
        smali_dex1_account,
        smali_dex1_tb,
    ])
    .expect("assemble dex1");

    // DEX 2: late-DEX classes (`QRCodeScanPresenter`, `pp8$c implements zr8`, `pp8#c` calling `new as8$d()`, `ds8`)
    let smali_dex2_qr = r#"
.class public Lcom/example/forum/QRCodeScanPresenter;
.super Ljava/lang/Object;

.method public scan()Ljava/lang/String;
.registers 2
const-string v0, "qr_result"
return-object v0
.end method
"#;
    let smali_dex2_pp8_c = r#"
.class public Lcom/example/forum/pp8$c;
.super Ljava/lang/Object;
.implements Lcom/example/forum/zr8;

.method public constructor <init>()V
.registers 1
invoke-direct {p0}, Ljava/lang/Object;-><init>()V
return-void
.end method
"#;
    let smali_dex2_pp8 = r#"
.class public Lcom/example/forum/pp8;
.super Ljava/lang/Object;

.method public c()Lcom/example/forum/as8$d;
.registers 2
new-instance v0, Lcom/example/forum/as8$d;
invoke-direct {v0}, Lcom/example/forum/as8$d;-><init>()V
return-object v0
.end method
"#;
    let smali_dex2_ds8 = r#"
.class public Lcom/example/forum/ds8;
.super Ljava/lang/Object;

.method public tag()Ljava/lang/String;
.registers 2
const-string v0, "tbds8_noise"
return-object v0
.end method
"#;
    let dex2 = dex_core::assemble_smali_to_dex(&[
        smali_dex2_qr,
        smali_dex2_pp8_c,
        smali_dex2_pp8,
        smali_dex2_ds8,
    ])
    .expect("assemble dex2");

    // Manifest with 3 BROWSABLE routes targeting the same SchemaRouteActivity (must aggregate into 1 lead!)
    let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.forum">
<application android:label="Demo Forum">
    <activity android:name="com.example.forum.SchemaRouteActivity" android:exported="true">
        <intent-filter>
            <action android:name="android.intent.action.VIEW" />
            <category android:name="android.intent.category.DEFAULT" />
            <category android:name="android.intent.category.BROWSABLE" />
            <data android:scheme="demoapp" android:host="post" />
        </intent-filter>
        <intent-filter>
            <action android:name="android.intent.action.VIEW" />
            <category android:name="android.intent.category.DEFAULT" />
            <category android:name="android.intent.category.BROWSABLE" />
            <data android:scheme="demoapp" android:host="feed" />
        </intent-filter>
        <intent-filter>
            <action android:name="android.intent.action.VIEW" />
            <category android:name="android.intent.category.DEFAULT" />
            <category android:name="android.intent.category.BROWSABLE" />
            <data android:scheme="demoopen" android:host="m.example.com" />
        </intent-filter>
    </activity>
</application>
</manifest>"#;
    let manifest_axml =
        axml_arsc::compile_xml_to_axml(manifest_xml, None).expect("compile manifest");

    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated("AndroidManifest.xml", &manifest_axml)
        .add_stored("classes.dex", &dex1.dex_bytes)
        .add_stored("classes2.dex", &dex2.dex_bytes);
    let apk_bytes = apk.build();

    let cache = std::env::temp_dir().join(format!("fe-multidex-fixes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache);
    std::fs::create_dir_all(&cache).unwrap();

    let session = ApkSession::from_bytes(apk_bytes.clone())
        .expect("open synthetic forum fixture")
        .with_cache_dir(cache.clone());

    // Issue #8 (zero ghost directories on read-only commands)
    let _ = session.inspect();
    assert!(!session.is_persistent_index_ready());
    let _ = session.classes(ClassesQuery::default()).unwrap();
    let audit_before_index = session.run_security_audit();
    let dir_entries: Vec<_> = std::fs::read_dir(&cache).unwrap().collect();
    assert!(
        dir_entries.is_empty(),
        "read-only inspect/classes/audit must NOT create ghost cache dirs: {dir_entries:?}"
    );

    // Issue #7a: webview-resource-proxy-lfi fires on obfuscated helper `as8#f`!
    assert!(
        audit_before_index
            .data
            .code_findings
            .iter()
            .any(|f| f.id == "webview-resource-proxy-lfi" && f.method_id.contains("as8#f")),
        "expected webview-resource-proxy-lfi on as8#f: {:?}",
        audit_before_index.data.code_findings
    );
    // Issue #7b: plaintext-credential-storage fires on AccountDb#save (session_token/login_token)!
    assert!(
        audit_before_index.data.code_findings.iter().any(|f| {
            f.id == "plaintext-credential-storage"
                && f.method_id.contains("AccountDb#save")
                && f.description.contains("session_token")
        }),
        "expected plaintext-credential-storage on AccountDb#save: {:?}",
        audit_before_index.data.code_findings
    );
    // Issue #7c: 3 BROWSABLE routes on SchemaRouteActivity aggregate into 1 lead!
    let browsable_leads: Vec<_> = audit_before_index
        .data
        .attack_surface
        .iter()
        .filter(|l| l.kind == "deeplink_browsable")
        .collect();
    assert_eq!(
        browsable_leads.len(),
        1,
        "expected 3 SchemaRouteActivity routes aggregated into 1 lead: {browsable_leads:?}"
    );
    assert!(
        browsable_leads[0].title.contains("3 条路由"),
        "expected route count in title: {:?}",
        browsable_leads[0]
    );

    // Issue #4a: `cls -s zr8` matches interface implementor `pp8$c`!
    let impls = session
        .classes(ClassesQuery {
            super_class: Some("zr8".into()),
            ..Default::default()
        })
        .expect("cls -s zr8");
    assert!(
        impls
            .data
            .items
            .iter()
            .any(|c| c.name == "com.example.forum.pp8$c"),
        "cls -s zr8 must find interface implementor pp8$c: {:?}",
        impls.data.items
    );

    // Issue #4b: `xref -k type_ref --to class:com.example.forum.zr8` finds BOTH `pp8$c` (implements) & `as8` (field)!
    let type_xrefs = session
        .xrefs(XRefQuery {
            to_id: Some("class:com.example.forum.zr8".into()),
            from_id: None,
            kind: Some("type_ref".into()),
            limit: 20,
        })
        .expect("xref type_ref zr8");
    assert!(
        type_xrefs
            .data
            .items
            .iter()
            .any(|x| x.from_id == "class:com.example.forum.pp8$c"),
        "expected implements type_ref from pp8$c: {:?}",
        type_xrefs.data.items
    );
    assert!(
        type_xrefs
            .data
            .items
            .iter()
            .any(|x| x.from_id.contains("com.example.forum.as8#a")),
        "expected field type_ref from as8#a: {:?}",
        type_xrefs.data.items
    );

    // Issue #2: `dec BaseWebView#shouldInterceptRequest` returns NotFound with inner-class hint!
    let dec_err = session
        .decompile(
            "com.example.forum.BaseWebView#shouldInterceptRequest",
            DecompileOptions::default(),
        )
        .expect_err("missing method must not silently return empty class");
    let err_msg = dec_err.to_string();
    assert!(
        err_msg.contains("BaseWebView$a#shouldInterceptRequest"),
        "expected inner class suggestion in error message, got: {err_msg}"
    );

    // Issue #1 & #6: Full-DEX code search (`QRCodeScanPresenter`, `new as8$d`, `--case`, `--exact`, `--regex`)
    let qr_hits = session
        .search(SearchQuery {
            query: "QRCodeScanPresenter".into(),
            scopes: vec!["code".into()],
            limit: 10,
            ..Default::default()
        })
        .expect("code search QRCodeScanPresenter");
    assert!(
        qr_hits
            .data
            .hits
            .iter()
            .any(|h| h.title.contains("QRCodeScanPresenter")),
        "late-DEX QRCodeScanPresenter must be found: {:?}",
        qr_hits.data.hits
    );

    let ctor_hits = session
        .search(SearchQuery {
            query: "new as8$d".into(),
            scopes: vec!["code".into()],
            limit: 10,
            ..Default::default()
        })
        .expect("code search new as8$d");
    assert!(
        ctor_hits.data.hits.iter().any(|h| h.title.starts_with("com.example.forum.pp8:")),
        "expected `new as8$d` found in pp8: {:?}",
        ctor_hits.data.hits
    );

    let exact_ds8 = session
        .search(SearchQuery {
            query: "ds8".into(),
            scopes: vec!["code".into()],
            limit: 10,
            exact: true,
            ..Default::default()
        })
        .expect("exact search ds8");
    assert!(
        exact_ds8.data.hits.iter().any(|h| h.snippet.contains("class ds8")),
        "expected exact ds8 match: {:?}",
        exact_ds8.data.hits
    );
    assert!(
        exact_ds8.data.hits.iter().all(|h| !h.snippet.contains("tbds8_noise")),
        "exact match for `ds8` must NOT match `tbds8_noise`: {:?}",
        exact_ds8.data.hits
    );

    let case_hits = session
        .search(SearchQuery {
            query: "demowebview".into(),
            scopes: vec!["code".into()],
            limit: 10,
            case_sensitive: true,
            ..Default::default()
        })
        .expect("case-sensitive search");
    assert!(
        case_hits.data.hits.iter().any(|h| h.snippet.contains("\"demowebview\"")),
        "expected exact-case lowercase literal hit: {:?}",
        case_hits.data.hits
    );
    assert!(
        case_hits.data.hits.iter().all(|h| !h.snippet.contains("class DemoWebView")),
        "case-sensitive `demowebview` must NOT match `class DemoWebView`: {:?}",
        case_hits.data.hits
    );

    let regex_hits = session
        .search(SearchQuery {
            query: r"new\s+as8\$[a-z]".into(),
            scopes: vec!["code".into()],
            limit: 10,
            regex: true,
            ..Default::default()
        })
        .expect("regex search");
    assert!(
        regex_hits.data.hits.iter().any(|h| h.title.starts_with("com.example.forum.pp8:")),
        "expected regex hit in pp8: {:?}",
        regex_hits.data.hits
    );

    // Ephemeral `--no-cache` session cleans up its temp dir on Drop!
    let eph_dir = {
        let eph = ApkSession::from_bytes(apk_bytes)
            .expect("open ephemeral")
            .with_ephemeral_cache();
        let dir = eph.cache_dir().to_path_buf();
        let _ = eph.build_index().expect("build ephemeral index");
        assert!(dir.exists());
        dir
    };
    assert!(
        !eph_dir.exists(),
        "ephemeral cache dir must be removed on session drop: {}",
        eph_dir.display()
    );

    let _ = std::fs::remove_dir_all(&cache);
}

#[test]
fn eval_9point_fixes_audit_fp_routers_bundles_export_manifest_compact_and_res_inline() {
    // DEX 1 (classes.dex): Annotation router table + Outer/Outer$Inner + benign MediaStore ContentValues write
    let smali_router_bean = r#"
.class public Lcom/demo/router/internal/RoutesBean;
.super Ljava/lang/Object;
.method public constructor <init>()V
    .registers 1
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method
"#;
    let smali_route_table = r#"
.class public Lcom/demo/AppRoutes;
.super Ljava/lang/Object;
.implements Lcom/demo/router/internal/IRoutes;
.method public constructor <init>()V
    .registers 1
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method
"#;
    let smali_outer = r#"
.class public Lcom/demo/Outer;
.super Ljava/lang/Object;
.method public saveMedia(Landroid/content/ContentValues;Ljava/io/File;Ljava/lang/String;)Ljava/io/File;
    .registers 6
    const-string v0, "_display_name"
    invoke-virtual {p1, v0, p3}, Landroid/content/ContentValues;->put(Ljava/lang/String;Ljava/lang/String;)V
    new-instance v1, Ljava/io/File;
    invoke-direct {v1, p2, p3}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    new-instance v0, Ljava/io/FileOutputStream;
    invoke-direct {v0, v1}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V
    return-object v1
.end method
"#;
    let smali_inner = r#"
.class public Lcom/demo/Outer$Inner;
.super Ljava/lang/Object;
.method public ping()I
    .registers 2
    const/4 v0, 0x7
    return v0
.end method
"#;
    let dex1 = dex_core::assemble_smali_to_dex(&[
        smali_router_bean,
        smali_route_table,
        smali_outer,
        smali_inner,
    ])
    .expect("dex1")
    .dex_bytes;

    // DEX 2 (classes2.dex): Real dirty-stream + Guarded WebView LFI + Meishe SDK hotpatch
    let smali_real_dirty = r#"
.class public Lcom/demo/RealDirtyStream;
.super Ljava/lang/Object;
.method public copyFromCursor(Landroid/database/Cursor;Ljava/io/File;)Ljava/io/File;
    .registers 5
    const-string v0, "_display_name"
    const/4 v1, 0x0
    invoke-interface {p1, v1}, Landroid/database/Cursor;->getString(I)Ljava/lang/String;
    move-result-object v0
    new-instance v1, Ljava/io/File;
    invoke-direct {v1, p2, v0}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    new-instance v0, Ljava/io/FileOutputStream;
    invoke-direct {v0, v1}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V
    return-object v1
.end method
"#;
    let smali_guarded_wv = r#"
.class public Lcom/demo/GuardedWebProxy;
.super Landroid/webkit/WebViewClient;
.method public shouldInterceptRequest(Landroid/webkit/WebView;Landroid/webkit/WebResourceRequest;)Landroid/webkit/WebResourceResponse;
    .registers 6
    invoke-interface {p2}, Landroid/webkit/WebResourceRequest;->getUrl()Landroid/net/Uri;
    move-result-object v0
    invoke-virtual {v0}, Landroid/net/Uri;->getPath()Ljava/lang/String;
    move-result-object v1
    const-string v2, ".."
    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z
    move-result v2
    const-string v2, "/safe/root/"
    invoke-virtual {v1, v2}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
    move-result v2
    new-instance v2, Ljava/io/File;
    invoke-direct {v2, v1}, Ljava/io/File;-><init>(Ljava/lang/String;)V
    new-instance v3, Ljava/io/FileInputStream;
    invoke-direct {v3, v2}, Ljava/io/FileInputStream;-><init>(Ljava/io/File;)V
    new-instance v0, Landroid/webkit/WebResourceResponse;
    const-string v1, "text/plain"
    const-string v2, "utf-8"
    invoke-direct {v0, v1, v2, v3}, Landroid/webkit/WebResourceResponse;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/io/InputStream;)V
    return-object v0
.end method
"#;
    let smali_meishe = r#"
.class public Lcom/meicam/sdk/NvsHotLoader;
.super Ljava/lang/Object;
.method public loadPlugin(Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)Ldalvik/system/DexClassLoader;
    .registers 6
    const-string v1, "nativeLibraryPathElements"
    new-instance v0, Ldalvik/system/DexClassLoader;
    const/4 v1, 0x0
    invoke-direct {v0, p1, p2, v1, p3}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    return-object v0
.end method
"#;
    let dex2 =
        dex_core::assemble_smali_to_dex(&[smali_real_dirty, smali_guarded_wv, smali_meishe])
            .expect("dex2")
            .dex_bytes;

    // DEX 10 (classes10.dex): tests natural numeric ordering (`classes.dex`, `classes2.dex`, `classes10.dex`)
    let smali_dex10 = r#"
.class public Lcom/demo/LateDexMarker;
.super Ljava/lang/Object;
.method public tag()Ljava/lang/String;
    .registers 2
    const-string v0, "late-dex-10"
    return-object v0
.end method
"#;
    let dex10 = dex_core::assemble_smali_to_dex(&[smali_dex10])
        .expect("dex10")
        .dex_bytes;

    let bundles_json = br#"{"bundles":[{"name":"webview","remote":true},{"name":"checkout","remote":true},{"name":"push","remote":true}]}"#;

    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated(
        "AndroidManifest.xml",
        &fe_fixtures::sample_manifest_axml(false),
    )
    .add_stored("resources.arsc", &fe_fixtures::sample_modern_arsc(false))
    .add_deflated(
        "res/xml/network_security_config.xml",
        &fe_fixtures::sample_netsec_xml(),
    )
    .add_deflated("assets/bundles.json", bundles_json)
    .add_stored("classes.dex", &dex1)
    .add_stored("classes2.dex", &dex2)
    .add_stored("classes10.dex", &dex10);

    let cache = std::env::temp_dir().join(format!("fe-eval9-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache);
    let session = ApkSession::from_bytes(apk.build())
        .expect("open eval9 apk")
        .with_cache_dir(cache.clone());

    // 1. Audit FP reduction checks
    let audit = session.run_security_audit();
    let dirty_findings: Vec<_> = audit
        .data
        .code_findings
        .iter()
        .filter(|f| f.id == "dirty-stream-traversal")
        .collect();
    assert!(
        dirty_findings.iter().all(|f| !f.class_name.contains("Outer")),
        "MediaStore ContentValues.put(_display_name) must NOT trigger dirty-stream-traversal: {dirty_findings:?}"
    );
    assert!(
        dirty_findings
            .iter()
            .any(|f| f.class_name == "com.demo.RealDirtyStream"),
        "Real Cursor.getString + _display_name + File must still trigger dirty-stream-traversal: {dirty_findings:?}"
    );

    let guarded_wv = audit
        .data
        .code_findings
        .iter()
        .find(|f| f.class_name == "com.demo.GuardedWebProxy")
        .expect("expected finding for GuardedWebProxy");
    assert_eq!(
        guarded_wv.id, "webview-resource-proxy-lfi-guarded",
        "guarded WebView path proxy must downgrade rule_id: {guarded_wv:?}"
    );
    assert_eq!(guarded_wv.severity, "low");

    let meishe_finding = audit
        .data
        .code_findings
        .iter()
        .find(|f| f.class_name == "com.meicam.sdk.NvsHotLoader" && f.id == "hotpatch-loader-hook")
        .expect("expected hotpatch-loader-hook finding for Meishe SDK");
    assert_eq!(
        meishe_finding.severity, "low",
        "Meishe SDK hotpatch-loader-hook must be downgraded to low: {meishe_finding:?}"
    );
    assert!(
        meishe_finding.description.contains("第三方 SDK 降噪"),
        "expected SDK noise-reduction tag in description: {meishe_finding:?}"
    );

    // 2. Router framework + dynamic bundle detection in `intel` & `audit`
    let intel = session.analyze_intel();
    assert!(
        intel
            .data
            .routers
            .iter()
            .any(|r| r.framework == "Annotation Router Table"),
        "expected Annotation Router Table detected in intel: {:?}",
        intel.data.routers
    );
    assert!(
        intel
            .data
            .dynamic_bundles
            .iter()
            .any(|b| b.manifest_file.as_deref() == Some("assets/bundles.json")
                && b.bundle_names.iter().any(|n| n == "webview")),
        "expected assets/bundles.json dynamic bundle detected: {:?}",
        intel.data.dynamic_bundles
    );
    assert!(
        audit
            .data
            .attack_surface
            .iter()
            .any(|l| l.kind == "dynamic_bundles"),
        "expected dynamic_bundles surface lead in audit: {:?}",
        audit.data.attack_surface
    );

    // 3. Export ordering, `export-manifest.json`, `--components`, `--strings`, and `--merge-inner`
    let out_dir = std::env::temp_dir().join(format!("fe-eval9-export-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out_dir);
    let exp = session
        .export_project(ExportOptions {
            output_dir: out_dir.clone(),
            export_java: true,
            export_resources: false,
            export_components: true,
            export_strings: true,
            apply_annotations: false,
            merge_inner_classes: true,
            ..Default::default()
        })
        .expect("export eval9");
    let dex_order: Vec<&str> = exp.data.per_dex.iter().map(|d| d.dex.as_str()).collect();
    assert_eq!(
        dex_order,
        vec!["classes.dex", "classes2.dex", "classes10.dex"],
        "per_dex must be in natural numeric order: {dex_order:?}"
    );
    assert!(out_dir.join("export-manifest.json").exists());
    assert!(out_dir.join("structure/components.md").exists());
    assert!(out_dir.join("strings/dex-strings.txt").exists());
    let outer_java =
        std::fs::read_to_string(out_dir.join("sources/com/demo/Outer.java")).expect("Outer.java");
    assert!(
        outer_java.contains("class Inner") || outer_java.contains("Outer$Inner"),
        "expected Outer$Inner merged into Outer.java:\n{outer_java}"
    );
    assert!(
        !out_dir.join("sources/com/demo/Outer$Inner.java").exists(),
        "merged inner class must not emit separate Outer$Inner.java"
    );
    let _ = std::fs::remove_dir_all(&out_dir);

    // 4. `manifest -c --compact`
    let full_c = session
        .manifest(ManifestView::Components)
        .expect("components");
    let compact_c = session
        .manifest(ManifestView::ComponentsCompact)
        .expect("components compact");
    match &compact_c.data {
        ManifestData::ComponentsCompact { components, .. } => {
            assert!(!components.is_empty());
        }
        other => panic!("expected ComponentsCompact, got {other:?}"),
    }
    assert!(
        serde_json::to_string(&compact_c.data).unwrap().len()
            < serde_json::to_string(&full_c.data).unwrap().len(),
        "compact components JSON should be strictly smaller than full components JSON"
    );

    // 5. `res -i 0x7f020007` auto-decodes linked `res/xml/network_security_config.xml` inline!
    let res = session
        .resources(ResourceQuery {
            res_id: Some(0x7f02_0007),
            ..Default::default()
        })
        .expect("res by id");
    match res.data {
        ResourceResponse::ById {
            decoded_file_path,
            decoded_xml,
            ..
        } => {
            assert_eq!(
                decoded_file_path.as_deref(),
                Some("res/xml/network_security_config.xml")
            );
            let xml = decoded_xml.expect("expected inline decoded XML");
            assert!(
                xml.contains("network-security-config"),
                "unexpected inline decoded XML:\n{xml}"
            );
        }
        other => panic!("expected ResourceResponse::ById, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&cache);
}

#[test]
fn eval_round2_static_values_sast_rules_fp_tiering_and_fast_direct_xref_callgraph() {
    let smali_utils = r#"
.class public Lcom/demo/UtilsKt;
.super Ljava/lang/Object;
.field public static final a:Ljava/lang/String; = "https://cookie-sentinel.fe.local/"
.method public static helper()V
    .registers 0
    return-void
.end method
"#;
    let smali_web_inject = r#"
.class public Lcom/demo/WebInjectBridge;
.super Ljava/lang/Object;
.method public handleUri(Landroid/webkit/WebView;Landroid/net/Uri;)V
    .registers 5
    const-string v0, "__injectScript"
    invoke-virtual {p2, v0}, Landroid/net/Uri;->getQueryParameter(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v1
    const/4 v0, 0x0
    invoke-virtual {p1, v1, v0}, Landroid/webkit/WebView;->evaluateJavascript(Ljava/lang/String;Landroid/webkit/ValueCallback;)V
    return-void
.end method
"#;
    let smali_jsb_regex = r#"
.class public Lcom/demo/JsbControllerManager;
.super Ljava/lang/Object;
.method public isAllowedHost(Ljava/lang/String;)Z
    .registers 4
    const-string v0, ".*\\.example\\.com"
    invoke-static {v0}, Ljava/util/regex/Pattern;->compile(Ljava/lang/String;)Ljava/util/regex/Pattern;
    move-result-object v0
    invoke-virtual {v0, p1}, Ljava/util/regex/Pattern;->matcher(Ljava/lang/CharSequence;)Ljava/util/regex/Matcher;
    move-result-object v0
    invoke-virtual {v0}, Ljava/util/regex/Matcher;->find()Z
    move-result v0
    return v0
.end method
"#;
    let smali_task_safe_sql = r#"
.class public Lcom/demo/TaskDb;
.super Ljava/lang/Object;
.method public loadSafe(Landroid/database/sqlite/SQLiteDatabase;Ljava/lang/String;[Ljava/lang/String;)Landroid/database/Cursor;
    .registers 6
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    const-string v1, "log:"
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {v0, p2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    const-string v1, "SELECT * FROM task WHERE id = ?"
    invoke-virtual {p1, v1, p3}, Landroid/database/sqlite/SQLiteDatabase;->rawQuery(Ljava/lang/String;[Ljava/lang/String;)Landroid/database/Cursor;
    move-result-object v0
    return-object v0
.end method
"#;
    let smali_real_sql = r#"
.class public Lcom/demo/RealSqlVuln;
.super Ljava/lang/Object;
.method public query(Landroid/database/sqlite/SQLiteDatabase;Ljava/lang/String;)Landroid/database/Cursor;
    .registers 5
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    const-string v1, "SELECT * FROM users WHERE name = "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {v0, p2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    const/4 v1, 0x0
    invoke-virtual {p1, v0, v1}, Landroid/database/sqlite/SQLiteDatabase;->rawQuery(Ljava/lang/String;[Ljava/lang/String;)Landroid/database/Cursor;
    move-result-object v0
    return-object v0
.end method
"#;
    let smali_entry = r#"
.class public Lcom/demo/Entry;
.super Ljava/lang/Object;
.method public start(Lcom/demo/RealSqlVuln;Landroid/database/sqlite/SQLiteDatabase;Ljava/lang/String;)V
    .registers 5
    invoke-virtual {p1, p2, p3}, Lcom/demo/RealSqlVuln;->query(Landroid/database/sqlite/SQLiteDatabase;Ljava/lang/String;)Landroid/database/Cursor;
    return-void
.end method
"#;
    let smali_qq_sdk = r#"
.class public Lcom/tencent/open/utils/l;
.super Ljava/lang/Object;
.method public save(Landroid/net/Uri;Ljava/io/File;)Ljava/io/File;
    .registers 5
    invoke-virtual {p1}, Landroid/net/Uri;->getLastPathSegment()Ljava/lang/String;
    move-result-object v0
    new-instance v1, Ljava/io/File;
    invoke-direct {v1, p2, v0}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    new-instance v0, Ljava/io/FileOutputStream;
    invoke-direct {v0, v1}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V
    return-object v1
.end method
"#;
    let smali_internal_crypto = r#"
.class public Lcom/demo/InternalCrypto;
.super Ljava/lang/Object;
.method public mkKey()Ljavax/crypto/spec/SecretKeySpec;
    .registers 4
    const-string v0, "0123456789abcdef0123456789abcdef"
    invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B
    move-result-object v0
    const-string v1, "AES"
    new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
    invoke-direct {v2, v0, v1}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
    return-object v2
.end method
"#;
    let smali_bugly_crypto = r#"
.class public Lcom/tencent/bugly/Crypto;
.super Ljava/lang/Object;
.method public mkKey()Ljavax/crypto/spec/SecretKeySpec;
    .registers 4
    const-string v0, "fedcba9876543210fedcba9876543210"
    invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B
    move-result-object v0
    const-string v1, "AES"
    new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
    invoke-direct {v2, v0, v1}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
    return-object v2
.end method
"#;

    let dex1 = dex_core::assemble_smali_to_dex(&[
        smali_utils,
        smali_web_inject,
        smali_jsb_regex,
        smali_task_safe_sql,
        smali_real_sql,
    ])
    .expect("dex1")
    .dex_bytes;
    let dex2 = dex_core::assemble_smali_to_dex(&[
        smali_entry,
        smali_qq_sdk,
        smali_internal_crypto,
        smali_bugly_crypto,
    ])
    .expect("dex2")
    .dex_bytes;

    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated(
        "AndroidManifest.xml",
        &fe_fixtures::sample_manifest_axml(false),
    )
    .add_stored("classes.dex", &dex1)
    .add_stored("classes2.dex", &dex2);

    let cache = std::env::temp_dir().join(format!("fe-eval-r2-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache);
    let session = ApkSession::from_bytes(apk.build())
        .expect("open eval r2 apk")
        .with_cache_dir(cache.clone());

    // 1. static_values visible in `outline`, `decompile`, AND `search -s code`!
    let ol = session.outline("com.demo.UtilsKt").expect("outline UtilsKt");
    assert_eq!(
        ol.data.outline.fields[0].initial_value.as_deref(),
        Some("\"https://cookie-sentinel.fe.local/\"")
    );
    let dec = session
        .decompile("com.demo.UtilsKt", DecompileOptions::default())
        .expect("dec UtilsKt");
    assert!(
        dec.data
            .result
            .source_code
            .contains("cookie-sentinel.fe.local"),
        "static_values missing in decompiled UtilsKt:\n{}",
        dec.data.result.source_code
    );
    let code_hits = session
        .search(SearchQuery {
            query: "cookie-sentinel.fe.local".into(),
            scopes: vec!["code".into()],
            limit: 10,
            ..Default::default()
        })
        .expect("search static_values in code");
    assert!(
        code_hits
            .data
            .hits
            .iter()
            .any(|h| h.title.starts_with("com.demo.UtilsKt:")),
        "search -s code must find static_values-only constant: {:?}",
        code_hits.data.hits
    );

    // 2. SAST: 2 new rules + 2 FP eliminations + crypto severity tiering
    let audit = session.run_security_audit();
    assert!(
        audit.data.code_findings.iter().any(|f| {
            f.id == "webview-js-injection"
                && f.class_name == "com.demo.WebInjectBridge"
                && f.severity == "high"
        }),
        "expected high webview-js-injection finding: {:?}",
        audit.data.code_findings
    );
    assert!(
        audit.data.code_findings.iter().any(|f| {
            f.id == "url-regex-allowlist-bypass"
                && f.class_name == "com.demo.JsbControllerManager"
                && f.severity == "high"
        }),
        "expected high url-regex-allowlist-bypass finding: {:?}",
        audit.data.code_findings
    );
    assert!(
        audit
            .data
            .code_findings
            .iter()
            .all(|f| !(f.id == "sql-injection" && f.class_name == "com.demo.TaskDb")),
        "parameterized TaskDb.loadSafe must NOT trigger sql-injection FP: {:?}",
        audit.data.code_findings
    );
    assert!(
        audit
            .data
            .code_findings
            .iter()
            .any(|f| f.id == "sql-injection" && f.class_name == "com.demo.RealSqlVuln"),
        "real concatenated RealSqlVuln.query must still trigger sql-injection: {:?}",
        audit.data.code_findings
    );
    let qq_dirty = audit
        .data
        .code_findings
        .iter()
        .find(|f| f.id == "dirty-stream-traversal" && f.class_name == "com.tencent.open.utils.l")
        .expect("expected downgraded QQ SDK dirty-stream-traversal");
    assert_eq!(qq_dirty.severity, "low");
    assert!(qq_dirty.description.contains("第三方 SDK 降噪"));

    let internal_crypto = audit
        .data
        .code_findings
        .iter()
        .find(|f| f.id == "crypto-hardcoded-key" && f.class_name == "com.demo.InternalCrypto")
        .expect("expected InternalCrypto finding");
    assert_eq!(
        internal_crypto.severity, "medium",
        "unreachable/non-exposed hardcoded key must tier to medium instead of flooding high: {internal_crypto:?}"
    );
    let bugly_crypto = audit
        .data
        .code_findings
        .iter()
        .find(|f| f.id == "crypto-hardcoded-key" && f.class_name == "com.tencent.bugly.Crypto")
        .expect("expected Bugly SDK crypto finding");
    assert_eq!(bugly_crypto.severity, "low");

    // 3. Zero-index direct DEX `xrefs_fast` & `callgraph_fast` on a brand-new cache dir (ZERO index.db created!)
    let cache_fast =
        std::env::temp_dir().join(format!("fe-eval-r2-fast-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_fast);
    let fast_session = ApkSession::from_bytes(apk.build())
        .expect("open fast session")
        .with_cache_dir(cache_fast.clone());
    let idx_path = cache_fast.join(fast_session.sha256()).join("index.db");
    assert!(!idx_path.exists(), "index.db must not exist before fast xref/cg");

    let xr_fast = fast_session
        .xrefs_fast(XRefQuery {
            to_id: Some("com.demo.RealSqlVuln#query".into()),
            from_id: None,
            kind: Some("call".into()),
            limit: 20,
        })
        .expect("xrefs_fast");
    assert!(
        xr_fast
            .data
            .items
            .iter()
            .any(|x| x.from_id.contains("com.demo.Entry#start")),
        "xrefs_fast must find cross-DEX caller Entry#start: {:?}",
        xr_fast.data
    );
    let cg_callers = fast_session
        .callgraph_fast("com.demo.RealSqlVuln#query(SQLiteDatabase,String)", 2, "callers")
        .expect("callgraph_fast callers");
    assert!(
        cg_callers
            .data
            .edges
            .iter()
            .any(|e| e.from_id.contains("com.demo.Entry#start")),
        "callgraph_fast callers must find Entry#start: {:?}",
        cg_callers.data
    );
    let cg_callees = fast_session
        .callgraph_fast("com.demo.Entry#start", 2, "callees")
        .expect("callgraph_fast callees");
    assert!(
        cg_callees
            .data
            .edges
            .iter()
            .any(|e| e.to_id.contains("com.demo.RealSqlVuln#query")),
        "callgraph_fast callees must find RealSqlVuln#query: {:?}",
        cg_callees.data
    );
    assert!(
        !idx_path.exists(),
        "fast direct DEX xref/callgraph must NOT build index.db on disk!"
    );

    let _ = std::fs::remove_dir_all(&cache_fast);
    let _ = std::fs::remove_dir_all(&cache);
}

#[test]
fn eval_v12_sast_streaming_index_multipkg_and_compact_export() {
    // 1. Multi-package Manifest: applicationId `com.acme.app.blue`, `<application>` in `tv.acme.core`,
    //    exported launcher in `tv.acme.core`, sibling module `com.acme.pay`, plus 3rd-party SDKs.
    let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.acme.app.blue"
    android:versionCode="10"
    android:versionName="1.0.0">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />
    <application android:name="tv.acme.core.AcmeApplication" android:label="Acme">
        <activity android:name="tv.acme.core.MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <activity android:name="com.acme.pay.PayActivity" android:exported="true" />
        <activity android:name="com.google.android.gms.common.api.GoogleApiActivity" android:exported="false" />
    </application>
</manifest>"#;
    let manifest_axml = axml_arsc::compile_xml_to_axml(manifest_xml, None)
        .expect("compile multi-pkg manifest");

    // 2. Build DEX classes testing:
    //    - #13: cross-method `Uri.getQueryParameter` -> `WebView.evaluateJavascript` taint
    //    - #14: anchored `<clinit>` Pattern + `getHost()` + `find()` => ZERO CWE-20 FP,
    //           while unanchored Pattern + `find()` STILL alerts!
    //    - #15: foreground `onWindowFocusChanged` + `ClipboardManager.getPrimaryClip` + `Pattern.compile` + `routeTo`
    //    - #16: duplicate hardcoded AES key across 2 classes deduplicated + `findings_by_rule` populated
    let smali_js_inject = r#"
.class public Ltv/acme/core/BridgeActivity;
.super Landroid/app/Activity;

.method public onCreate(Landroid/os/Bundle;)V
    .registers 4
    invoke-virtual {p0}, Landroid/app/Activity;->getIntent()Landroid/content/Intent;
    move-result-object v0
    invoke-virtual {v0}, Landroid/content/Intent;->getData()Landroid/net/Uri;
    move-result-object v1
    const-string v2, "payload"
    invoke-virtual {v1, v2}, Landroid/net/Uri;->getQueryParameter(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v2
    invoke-virtual {p0, v2}, Ltv/acme/core/BridgeActivity;->execScript(Ljava/lang/String;)V
    return-void
.end method

.method public execScript(Ljava/lang/String;)V
    .registers 4
    const/4 v0, 0x0
    const/4 v1, 0x0
    invoke-virtual {v0, p1, v1}, Landroid/webkit/WebView;->evaluateJavascript(Ljava/lang/String;Landroid/webkit/ValueCallback;)V
    return-void
.end method
"#;

    let smali_safe_host_regex = r#"
.class public Ltv/acme/core/SafeHostWhitelist;
.super Ljava/lang/Object;

.field private static final ALLOW:Ljava/util/regex/Pattern;

.method static constructor <clinit>()V
    .registers 2
    const-string v0, "^([a-z0-9-]+\\.)*trusted\\.com$"
    invoke-static {v0}, Ljava/util/regex/Pattern;->compile(Ljava/lang/String;)Ljava/util/regex/Pattern;
    move-result-object v1
    sput-object v1, Ltv/acme/core/SafeHostWhitelist;->ALLOW:Ljava/util/regex/Pattern;
    return-void
.end method

.method public static isAllowed(Landroid/net/Uri;)Z
    .registers 3
    invoke-virtual {p0}, Landroid/net/Uri;->getHost()Ljava/lang/String;
    move-result-object v0
    sget-object v1, Ltv/acme/core/SafeHostWhitelist;->ALLOW:Ljava/util/regex/Pattern;
    invoke-virtual {v1, v0}, Ljava/util/regex/Pattern;->matcher(Ljava/lang/CharSequence;)Ljava/util/regex/Matcher;
    move-result-object v1
    invoke-virtual {v1}, Ljava/util/regex/Matcher;->find()Z
    move-result v0
    return v0
.end method
"#;

    let smali_bad_regex = r#"
.class public Ltv/acme/core/WeakHostWhitelist;
.super Ljava/lang/Object;

.method public static isAllowed(Ljava/lang/String;)Z
    .registers 3
    const-string v0, "trusted\\.com"
    invoke-static {v0}, Ljava/util/regex/Pattern;->compile(Ljava/lang/String;)Ljava/util/regex/Pattern;
    move-result-object v1
    invoke-virtual {v1, p0}, Ljava/util/regex/Pattern;->matcher(Ljava/lang/CharSequence;)Ljava/util/regex/Matcher;
    move-result-object v1
    invoke-virtual {v1}, Ljava/util/regex/Matcher;->find()Z
    move-result v0
    return v0
.end method
"#;

    let smali_clipboard = r#"
.class public Ltv/acme/core/ClipboardChecker;
.super Ljava/lang/Object;

.method public onWindowFocusChanged(ZLandroid/content/ClipboardManager;)V
    .registers 6
    invoke-virtual {p2}, Landroid/content/ClipboardManager;->getPrimaryClip()Landroid/content/ClipData;
    move-result-object v0
    const/4 v1, 0x0
    invoke-virtual {v0, v1}, Landroid/content/ClipData;->getItemAt(I)Landroid/content/ClipData$Item;
    move-result-object v0
    invoke-virtual {v0}, Landroid/content/ClipData$Item;->getText()Ljava/lang/CharSequence;
    move-result-object v0
    const-string v1, "acme://[a-z]+"
    invoke-static {v1}, Ljava/util/regex/Pattern;->compile(Ljava/lang/String;)Ljava/util/regex/Pattern;
    move-result-object v2
    invoke-virtual {v2, v0}, Ljava/util/regex/Pattern;->matcher(Ljava/lang/CharSequence;)Ljava/util/regex/Matcher;
    move-result-object v2
    invoke-static {v0}, Ltv/acme/core/Router;->routeTo(Ljava/lang/Object;)V
    return-void
.end method
"#;

    let smali_crypto_a = r#"
.class public Lcom/acme/pay/CryptoA;
.super Ljava/lang/Object;

.method public init()V
    .registers 4
    const-string v0, "MySharedAesKey16"
    invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B
    move-result-object v1
    const-string v2, "AES"
    new-instance v0, Ljavax/crypto/spec/SecretKeySpec;
    invoke-direct {v0, v1, v2}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
    return-void
.end method
"#;

    let smali_crypto_b = r#"
.class public Lcom/acme/pay/CryptoB;
.super Ljava/lang/Object;

.method public init()V
    .registers 4
    const-string v0, "MySharedAesKey16"
    invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B
    move-result-object v1
    const-string v2, "AES"
    new-instance v0, Ljavax/crypto/spec/SecretKeySpec;
    invoke-direct {v0, v1, v2}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
    return-void
.end method
"#;

    let smali_third_party = r#"
.class public Lcom/google/android/gms/Helper;
.super Ljava/lang/Object;

.method public static ping()V
    .registers 1
    return-void
.end method
"#;

    let dex1 = dex_core::assemble_smali_to_dex(&[
        smali_js_inject,
        smali_safe_host_regex,
        smali_bad_regex,
        smali_clipboard,
        smali_crypto_a,
        smali_crypto_b,
        smali_third_party,
    ])
    .expect("assemble dex1");

    // Add 9 extra small DEXs (total 10 DEXs > 8) to exercise compact export JSON (#11) & streaming indexer (#8)
    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated("AndroidManifest.xml", &manifest_axml)
        .add_stored("classes.dex", &dex1.dex_bytes);
    for n in 2..=10 {
        let extra_smali = format!(
            ".class public Lcom/acme/shard{n}/Shard{n};\n.super Ljava/lang/Object;\n.method public static id()I\n    .registers 1\n    const/4 v0, 0x1\n    return v0\n.end method\n"
        );
        let extra_dex = dex_core::assemble_smali_to_dex(&[extra_smali.as_str()]).expect("shard dex");
        apk.add_stored(format!("classes{n}.dex"), &extra_dex.dex_bytes);
    }

    let cache = std::env::temp_dir().join(format!("fe-eval-v12-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache);
    let session = ApkSession::from_bytes(apk.build())
        .expect("open v12 apk")
        .with_cache_dir(cache.clone());

    // #9: Unindexed audit emits explicit `unindexed_reachability_degraded` CoverageGap
    let audit = session.run_security_audit();
    assert!(!audit.data.reachability_indexed);
    assert!(
        audit
            .coverage_gaps
            .iter()
            .any(|g| g.kind == "unindexed_reachability_degraded" && g.hint.contains("build-index")),
        "unindexed audit must emit explicit coverage gap warning: {:?}",
        audit.coverage_gaps
    );

    // #13: Cross-method `query -> evaluateJavascript` detected as `webview-js-injection`
    assert!(
        audit
            .data
            .code_findings
            .iter()
            .any(|f| f.id == "webview-js-injection" && f.class_name == "tv.acme.core.BridgeActivity"),
        "expected cross-method webview-js-injection on BridgeActivity: {:?}",
        audit.data.code_findings
    );

    // #14: Anchored `<clinit>` regex + `getHost()` + `find()` produces ZERO CWE-20 FP,
    //      while unanchored `WeakHostWhitelist` still alerts!
    assert!(
        audit
            .data
            .code_findings
            .iter()
            .all(|f| !(f.id == "url-regex-allowlist-bypass"
                && f.class_name == "tv.acme.core.SafeHostWhitelist")),
        "anchored ^...$ + getHost() must NOT trigger CWE-20 FP: {:?}",
        audit.data.code_findings
    );
    assert!(
        audit
            .data
            .code_findings
            .iter()
            .any(|f| f.id == "url-regex-allowlist-bypass"
                && f.class_name == "tv.acme.core.WeakHostWhitelist"),
        "unanchored regex must still trigger CWE-20: {:?}",
        audit.data.code_findings
    );

    // #15: Foreground `onWindowFocusChanged` + clipboard + regex + `routeTo` triggers `clipboard-auto-dispatch`
    assert!(
        audit
            .data
            .code_findings
            .iter()
            .any(|f| f.id == "clipboard-auto-dispatch"
                && f.class_name == "tv.acme.core.ClipboardChecker"),
        "expected clipboard-auto-dispatch on ClipboardChecker: {:?}",
        audit.data.code_findings
    );

    // #16: Duplicate hardcoded AES key deduplicated into 1 finding + `findings_by_rule` populated
    let crypto_hits: Vec<_> = audit
        .data
        .code_findings
        .iter()
        .filter(|f| f.id == "crypto-hardcoded-key")
        .collect();
    assert_eq!(
        crypto_hits.len(),
        1,
        "identical hardcoded AES key across CryptoA/CryptoB must deduplicate to 1 finding: {crypto_hits:?}"
    );
    assert!(
        crypto_hits[0].description.contains("共 2 处命中")
            && crypto_hits[0].description.contains("com.acme.pay.CryptoB"),
        "deduplicated crypto finding must record total occurrence count: {:?}",
        crypto_hits[0]
    );
    assert!(
        !audit.data.findings_by_rule.is_empty()
            && audit
                .data
                .findings_by_rule
                .iter()
                .any(|g| g.id == "webview-js-injection"),
        "findings_by_rule must group active rules: {:?}",
        audit.data.findings_by_rule
    );

    // #10: Multi-package resolver resolves BOTH `com.acme` (vendor root of `com.acme.app.blue`) AND `tv.acme` (covering `tv.acme.core.*`)!
    let primary_pkgs = session.resolve_primary_packages();
    assert!(
        primary_pkgs.iter().any(|p| p == "com.acme")
            && primary_pkgs
                .iter()
                .any(|p| crate::matches_package_prefix("tv.acme.core.MainActivity", p)),
        "multi-package resolver must discover both com.acme and tv.acme.*: {primary_pkgs:?}"
    );
    assert!(
        primary_pkgs.iter().all(|p| !p.starts_with("com.google")),
        "multi-package resolver must exclude 3rd-party SDK packages: {primary_pkgs:?}"
    );

    // #10 & #11: `export -m` exports BOTH `com.acme.*` and `tv.acme.core.*`, skips `com.google.*`,
    //            AND omits verbose `per_dex` in stdout JSON when > 8 DEXs while writing full `export-manifest.json`!
    let out_compact =
        std::env::temp_dir().join(format!("fe-eval-v12-exp-compact-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out_compact);
    let exp_compact = session
        .export_project(ExportOptions {
            output_dir: out_compact.clone(),
            main_packages_only: true,
            export_java: true,
            export_resources: false,
            apply_annotations: false,
            ..Default::default()
        })
        .expect("export -m compact");
    assert_eq!(exp_compact.data.dex_count, 10);
    assert!(exp_compact.data.per_dex_omitted);
    assert!(
        exp_compact.data.per_dex.is_empty(),
        "compact export stdout must omit >8 passing per_dex entries"
    );
    assert!(out_compact.join("sources/tv/acme/core/BridgeActivity.java").exists());
    assert!(out_compact.join("sources/com/acme/pay/CryptoA.java").exists());
    assert!(out_compact.join("sources/com/acme/shard10/Shard10.java").exists());
    assert!(
        !out_compact
            .join("sources/com/google/android/gms/Helper.java")
            .exists(),
        "export -m must exclude third-party Google SDK class"
    );
    let manifest_disk: serde_json::Value = serde_json::from_slice(
        &std::fs::read(out_compact.join("export-manifest.json")).expect("read export-manifest"),
    )
    .expect("parse export-manifest");
    assert_eq!(
        manifest_disk["summary"]["per_dex"].as_array().map(|a| a.len()),
        Some(10),
        "export-manifest.json on disk must ALWAYS contain complete 10-DEX per_dex stats"
    );

    // #11 verbose mode retains all 10 per_dex inline
    let out_verbose =
        std::env::temp_dir().join(format!("fe-eval-v12-exp-verbose-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out_verbose);
    let exp_verbose = session
        .export_project(ExportOptions {
            output_dir: out_verbose.clone(),
            main_packages_only: true,
            export_java: true,
            export_resources: false,
            apply_annotations: false,
            verbose_per_dex: true,
            ..Default::default()
        })
        .expect("export -m verbose");
    assert!(!exp_verbose.data.per_dex_omitted);
    assert_eq!(exp_verbose.data.per_dex.len(), 10);

    // #8: Streaming `build_index` persists `class_count` in SQLite `meta` and warms cleanly
    let idx_cold = session.build_index().expect("cold streaming build_index");
    assert!(!idx_cold.stats.cache_hit);
    assert_eq!(idx_cold.data.dex_count, 10);
    assert_eq!(idx_cold.data.class_count, 16);
    let idx_warm = session.build_index().expect("warm build_index");
    assert!(idx_warm.stats.cache_hit);
    assert_eq!(idx_warm.data.class_count, 16);

    let _ = std::fs::remove_dir_all(&out_compact);
    let _ = std::fs::remove_dir_all(&out_verbose);
    let _ = std::fs::remove_dir_all(&cache);
}

#[test]
fn eval_v13_indirect_dispatch_callgraph_reflection_intent_callback_and_route_table_reachability() {
    let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.acme.dispatch"
    android:versionCode="1"
    android:versionName="1.0">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />
    <application android:label="DispatchDemo">
        <activity android:name="com.acme.dispatch.DeeplinkActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="acme" android:host="open" />
            </intent-filter>
        </activity>
        <activity android:name="com.acme.dispatch.WebViewActivity" android:exported="false" />
        <activity android:name="com.acme.dispatch.CheckoutActivity" android:exported="false" />
    </application>
</manifest>"#;
    let manifest_axml =
        axml_arsc::compile_xml_to_axml(manifest_xml, None).expect("compile dispatch manifest");

    // Chain 1 (3 indirect hops across Intent + named WebViewClient callback + Class.forName reflection!):
    //   DeeplinkActivity#onCreate --[Intent const-class]--> WebViewActivity#onCreate
    //   --[new CustomWebViewClient()]--> CustomWebViewClient#shouldInterceptRequest
    //   --[Class.forName("com.acme.dispatch.ReflectiveExec")]--> ReflectiveExec#execute -> Runtime.exec
    let smali_deeplink = r#"
.class public Lcom/acme/dispatch/DeeplinkActivity;
.super Landroid/app/Activity;

.method public onCreate(Landroid/os/Bundle;)V
    .registers 4
    new-instance v0, Landroid/content/Intent;
    const-class v1, Lcom/acme/dispatch/WebViewActivity;
    invoke-direct {v0, p0, v1}, Landroid/content/Intent;-><init>(Landroid/content/Context;Ljava/lang/Class;)V
    invoke-virtual {p0, v0}, Landroid/app/Activity;->startActivity(Landroid/content/Intent;)V
    return-void
.end method
"#;

    let smali_webview = r#"
.class public Lcom/acme/dispatch/WebViewActivity;
.super Landroid/app/Activity;

.method public onCreate(Landroid/os/Bundle;)V
    .registers 3
    new-instance v0, Lcom/acme/dispatch/CustomWebViewClient;
    invoke-direct {v0}, Lcom/acme/dispatch/CustomWebViewClient;-><init>()V
    return-void
.end method
"#;

    let smali_client = r#"
.class public Lcom/acme/dispatch/CustomWebViewClient;
.super Landroid/webkit/WebViewClient;

.method public constructor <init>()V
    .registers 1
    invoke-direct {p0}, Landroid/webkit/WebViewClient;-><init>()V
    return-void
.end method

.method public shouldInterceptRequest(Landroid/webkit/WebView;Ljava/lang/String;)Landroid/webkit/WebResourceResponse;
    .registers 4
    const-string v0, "com.acme.dispatch.ReflectiveExec"
    invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
    const/4 v0, 0x0
    return-object v0
.end method
"#;

    let smali_reflective = r#"
.class public Lcom/acme/dispatch/ReflectiveExec;
.super Ljava/lang/Object;

.method public execute(Ljava/lang/String;)V
    .registers 4
    invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;
    move-result-object v0
    invoke-virtual {v0, p1}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;
    return-void
.end method
"#;

    // Chain 2: Bytecode-generated route registration table (`RouteRegistry#loadInto`) mapping
    // `"/pay/checkout"` -> `CheckoutActivity.class`, where `CheckoutActivity#onCreate` calls `Runtime.exec`.
    let smali_router_table = r#"
.class public Lcom/acme/dispatch/RouteRegistry;
.super Ljava/lang/Object;

.method public static loadInto(Ljava/util/Map;)V
    .registers 4
    const-string v0, "/pay/checkout"
    const-class v1, Lcom/acme/dispatch/CheckoutActivity;
    invoke-interface {p0, v0, v1}, Ljava/util/Map;->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;
    return-void
.end method
"#;

    let smali_checkout = r#"
.class public Lcom/acme/dispatch/CheckoutActivity;
.super Landroid/app/Activity;

.method public onCreate(Landroid/os/Bundle;)V
    .registers 4
    invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;
    move-result-object v0
    const-string v1, "id"
    invoke-virtual {v0, v1}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;
    return-void
.end method
"#;

    let dex = dex_core::assemble_smali_to_dex(&[
        smali_deeplink,
        smali_webview,
        smali_client,
        smali_reflective,
        smali_router_table,
        smali_checkout,
    ])
    .expect("assemble dispatch dex");

    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated("AndroidManifest.xml", &manifest_axml)
        .add_stored("classes.dex", &dex.dex_bytes);

    let cache = std::env::temp_dir().join(format!("fe-eval-v13-dispatch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache);
    let session = ApkSession::from_bytes(apk.build())
        .expect("open v13 apk")
        .with_cache_dir(cache.clone());

    // Build v4 index containing `dispatch` edges
    let idx = session.build_index().expect("build v4 index");
    assert_eq!(idx.data.class_count, 6);

    // 1. Callgraph callers from `ReflectiveExec#execute` traverses all 3 indirect `dispatch` edges
    //    back to `DeeplinkActivity#onCreate`!
    let cg = session
        .callgraph("com.acme.dispatch.ReflectiveExec#execute", 4, "callers")
        .expect("callgraph callers");
    assert!(
        cg.data
            .edges
            .iter()
            .any(|e| e.kind == "dispatch" && e.from_id.contains("CustomWebViewClient#shouldInterceptRequest")),
        "callgraph must include reflection dispatch edge from CustomWebViewClient: {:?}",
        cg.data.edges
    );
    assert!(
        cg.data
            .edges
            .iter()
            .any(|e| e.kind == "dispatch" && e.from_id.contains("WebViewActivity#onCreate")),
        "callgraph must include callback dispatch edge from WebViewActivity: {:?}",
        cg.data.edges
    );
    assert!(
        cg.data
            .edges
            .iter()
            .any(|e| e.kind == "dispatch" && e.from_id.contains("DeeplinkActivity#onCreate")),
        "callgraph must include Intent dispatch edge from DeeplinkActivity: {:?}",
        cg.data.edges
    );

    // 2. Indexed security audit marks BOTH the 3-hop Intent+Callback+Reflection sink (`ReflectiveExec`)
    //    AND the bytecode RouteTable target (`CheckoutActivity`) as `exposed`!
    let audit = session.run_security_audit();
    assert!(audit.data.reachability_indexed);
    let reflective_hit = audit
        .data
        .code_findings
        .iter()
        .find(|f| f.class_name == "com.acme.dispatch.ReflectiveExec")
        .expect("expected cmd-exec finding on ReflectiveExec");
    assert_eq!(
        reflective_hit.reachability, "exposed",
        "3-hop Intent + WebViewClient callback + Class.forName reflection chain must resolve as exposed: {reflective_hit:?}"
    );
    assert!(
        reflective_hit
            .entry_path
            .as_deref()
            .unwrap_or("")
            .contains("DeeplinkActivity"),
        "entry_path must trace back to exported DeeplinkActivity: {reflective_hit:?}"
    );

    let checkout_hit = audit
        .data
        .code_findings
        .iter()
        .find(|f| f.class_name == "com.acme.dispatch.CheckoutActivity")
        .expect("expected cmd-exec finding on CheckoutActivity");
    assert_eq!(
        checkout_hit.reachability, "exposed",
        "bytecode RouteTable target CheckoutActivity must resolve as exposed: {checkout_hit:?}"
    );
    assert!(
        audit
            .data
            .attack_surface
            .iter()
            .any(|l| l.kind == "router_table" && l.detail.contains("/pay/checkout")),
        "attack_surface must surface discovered RouteTable(/pay/checkout): {:?}",
        audit.data.attack_surface
    );

    let _ = std::fs::remove_dir_all(&cache);
}

#[test]
fn search_filenames_and_all_file_contents_across_axml_assets_native_and_dex_without_index() {
    let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.acme.filesearch"
    android:versionCode="1"
    android:versionName="1.0">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />
    <application android:label="FileSearchApp">
        <activity android:name="com.acme.filesearch.MainActivity" android:exported="true" />
    </application>
</manifest>"#;
    let manifest_axml = axml_arsc::compile_xml_to_axml(manifest_xml, None).expect("manifest axml");

    let file_paths_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<paths>
    <external-path name="shared_needle_token" path="." />
</paths>"#;
    let file_paths_axml =
        axml_arsc::compile_xml_to_axml(file_paths_xml, None).expect("file_paths axml");

    let smali = r#"
.class public Lcom/acme/filesearch/MainActivity;
.super Landroid/app/Activity;

.method public tag()Ljava/lang/String;
    .registers 2
    const-string v0, "dex_shared_needle_token_99"
    return-object v0
.end method
"#;
    let dex = dex_core::assemble_smali_to_dex(&[smali]).expect("dex");

    let mut fake_so = vec![0x7f, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00, 0, 0, 0, 0];
    fake_so.extend_from_slice(b"native_shared_needle_token_so\0");

    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_deflated("AndroidManifest.xml", &manifest_axml)
        .add_deflated("res/xml/file_paths.xml", &file_paths_axml)
        .add_deflated(
            "assets/bundles.json",
            b"{\n  \"endpoint\": \"https://api.example.com/shared_needle_token\",\n  \"ok\": true\n}\n",
        )
        .add_stored("lib/arm64-v8a/libprobe.so", &fake_so)
        .add_stored("classes.dex", &dex.dex_bytes);

    let cache = std::env::temp_dir().join(format!("fe-filesearch-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache);
    let session = ApkSession::from_bytes(apk.build())
        .expect("open apk")
        .with_cache_dir(cache.clone());
    let idx_path = cache.join(session.sha256()).join("index.db");

    // 1. Filename search (`scope = "files"`): finds ZIP entries + virtual `.java` source filenames
    let f1 = session
        .search(SearchQuery {
            query: "bundles.json".into(),
            scopes: vec!["files".into()],
            limit: 20,
            case_sensitive: false,
            exact: false,
            regex: false,
        })
        .expect("filename search");
    assert!(
        f1.data
            .hits
            .iter()
            .any(|h| h.scope == "files" && h.canonical_id == "file:assets/bundles.json"),
        "expected file:assets/bundles.json: {:?}",
        f1.data.hits
    );

    let f_java = session
        .search(SearchQuery {
            query: "MainActivity.java".into(),
            scopes: vec!["files".into()],
            limit: 20,
            case_sensitive: false,
            exact: false,
            regex: false,
        })
        .expect("java filename search");
    assert!(
        f_java
            .data
            .hits
            .iter()
            .any(|h| h.scope == "files" && h.canonical_id == "class:com.acme.filesearch.MainActivity"),
        "expected virtual Java class filename hit: {:?}",
        f_java.data.hits
    );

    // 2. All-file content search (`scope = "content"`): hits decoded binary AXML, assets JSON (with line!),
    //    native `.so` binary strings (with hex offset!), and DEX string constants!
    let c1 = session
        .search(SearchQuery {
            query: "shared_needle_token".into(),
            scopes: vec!["content".into()],
            limit: 50,
            case_sensitive: false,
            exact: false,
            regex: false,
        })
        .expect("content search");
    let ids: Vec<&str> = c1.data.hits.iter().map(|h| h.canonical_id.as_str()).collect();
    assert!(
        ids.iter().any(|id| id.starts_with("file:res/xml/file_paths.xml#L")),
        "expected decoded binary XML hit in res/xml/file_paths.xml: {ids:?}"
    );
    assert!(
        ids.contains(&"file:assets/bundles.json#L2"),
        "expected exact line #L2 hit in assets/bundles.json: {ids:?}"
    );
    assert!(
        ids.iter().any(|id| id.starts_with("file:lib/arm64-v8a/libprobe.so@0x")),
        "expected native .so binary string hit with hex offset: {ids:?}"
    );
    assert!(
        ids.iter().any(|id| id.starts_with("file:classes.dex#str:")),
        "expected DEX string hit in classes.dex: {ids:?}"
    );

    // Also verifies decoded binary AndroidManifest.xml content search + regex mode
    let c_man = session
        .search(SearchQuery {
            query: "com\\.acme\\.filesearch\\.MainActivity".into(),
            scopes: vec!["content".into()],
            limit: 20,
            case_sensitive: true,
            exact: false,
            regex: true,
        })
        .expect("manifest regex content search");
    assert!(
        c_man
            .data
            .hits
            .iter()
            .any(|h| h.canonical_id.starts_with("file:AndroidManifest.xml#L")),
        "expected decoded binary AndroidManifest.xml regex hit: {:?}",
        c_man.data.hits
    );

    // Neither `files` nor `content` search should have triggered SQLite index creation!
    assert!(
        !idx_path.exists(),
        "files/content search must stay zero-index and not create index.db"
    );
    let _ = std::fs::remove_dir_all(&cache);
}

#[test]
fn custom_declarative_sast_rules_yaml_and_json_match_and_respect_sanitizer_exclusions() {
    let smali = r#"
.class public Lcom/acme/custom/Runner;
.super Ljava/lang/Object;

.method public unsafeExec(Ljava/lang/String;)V
    .registers 4
    const-string v0, "https://pre-internal.acme.corp/admin"
    invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;
    move-result-object v1
    invoke-virtual {v1, p1}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;
    return-void
.end method

.method public safeExec(Ljava/lang/String;)V
    .registers 4
    invoke-static {p1}, Lcom/acme/custom/AllowList;->verify(Ljava/lang/String;)Z
    invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;
    move-result-object v1
    invoke-virtual {v1, p1}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;
    return-void
.end method
"#;
    let assembled = dex_core::assemble_smali_to_dex(&[smali]).expect("assemble");
    let manifest_axml = axml_arsc::compile_xml_to_axml(
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.custom">
            <application android:debuggable="true">
                <activity android:name="com.acme.custom.Runner" android:exported="true" />
            </application>
        </manifest>"#,
        None,
    )
    .expect("axml");
    let mut apk_builder = fe_fixtures::SyntheticApkBuilder::new();
    apk_builder
        .add_stored("AndroidManifest.xml", &manifest_axml)
        .add_stored("classes.dex", &assembled.dex_bytes)
        .add_stored("assets/env.json", br#"{"env":"staging-secret-flag"}"#);
    let apk_bytes = apk_builder.build();

    let tmp = std::env::temp_dir().join(format!("fe-custom-rules-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let yaml_rule = tmp.join("corp.yaml");
    std::fs::write(
        &yaml_rule,
        r#"
---
id: corp-pre-url
title: Pre-release URL hardcoded
severity: medium
target: dex_string
match_regex: "https://pre-internal\\.acme\\.corp"
---
id: corp-runtime-exec
title: Unchecked Runtime.exec
severity: high
cwe: CWE-78
target: dex_call
all_calls:
  - Runtime;->exec
none_calls:
  - AllowList;->verify
description: Runtime.exec called without AllowList.verify
"#,
    )
    .expect("write yaml");

    let json_rule = tmp.join("extra.json");
    std::fs::write(
        &json_rule,
        r#"{"rules":[
            {"id":"corp-asset-staging","title":"Staging flag in asset","severity":"low","target":"asset_text","match_regex":"staging-secret-flag"},
            {"id":"corp-manifest-debug","title":"Debuggable manifest","severity":"high","target":"manifest_xml","match_regex":"android:debuggable=\"true\""}
        ]}"#,
    )
    .expect("write json");

    let session = ApkSession::from_bytes(apk_bytes)
        .expect("open")
        .with_cache_dir(tmp.join("cache"));
    let report = session.run_security_audit_with_options(&AuditOptions {
        custom_rules_paths: vec![tmp.clone()],
        disable_default_rules: true,
    });
    assert_eq!(report.data.custom_rules_loaded, 4);
    let ids: Vec<&str> = report
        .data
        .code_findings
        .iter()
        .map(|f| f.id.as_str())
        .collect();
    assert!(ids.contains(&"corp-pre-url"), "missing dex_string rule: {ids:?}");
    assert!(ids.contains(&"corp-asset-staging"), "missing asset_text rule: {ids:?}");
    assert!(ids.contains(&"corp-manifest-debug"), "missing manifest_xml rule: {ids:?}");

    // `dex_call` rule must hit `unsafeExec` ONLY and NOT `safeExec` (suppressed by `none_calls`)!
    let exec_hits: Vec<&str> = report
        .data
        .code_findings
        .iter()
        .filter(|f| f.id == "corp-runtime-exec")
        .map(|f| f.method_id.as_str())
        .collect();
    assert_eq!(
        exec_hits.len(),
        1,
        "safeExec must be excluded by none_calls sanitizer: {exec_hits:?}"
    );
    assert!(exec_hits[0].contains("#unsafeExec("), "expected unsafeExec: {exec_hits:?}");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn interprocedural_taint_tracks_3hop_unsafe_chain_and_recognizes_sanitized_path() {
    let smali_activity = r#"
.class public Lcom/acme/taint/DeepLinkActivity;
.super Landroid/app/Activity;

.method public onCreate(Landroid/content/Intent;)V
    .registers 4
    const-string v0, "js"
    invoke-virtual {p1, v0}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v1
    invoke-static {v1}, Lcom/acme/taint/BridgeHelper;->dispatch(Ljava/lang/String;)V
    return-void
.end method
"#;
    let smali_helper = r#"
.class public Lcom/acme/taint/BridgeHelper;
.super Ljava/lang/Object;

.method public static dispatch(Ljava/lang/String;)V
    .registers 3
    invoke-static {p0}, Lcom/acme/taint/BridgeHelper;->wrap(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0
    invoke-static {v0}, Lcom/acme/taint/WebExecutor;->run(Ljava/lang/String;)V
    return-void
.end method

.method public static wrap(Ljava/lang/String;)Ljava/lang/String;
    .registers 2
    invoke-virtual {p0}, Ljava/lang/String;->trim()Ljava/lang/String;
    move-result-object v0
    return-object v0
.end method
"#;
    let smali_sink = r#"
.class public Lcom/acme/taint/WebExecutor;
.super Ljava/lang/Object;

.method public static run(Ljava/lang/String;)V
    .registers 4
    const/4 v0, 0x0
    const/4 v1, 0x0
    invoke-virtual {v0, p0, v1}, Landroid/webkit/WebView;->evaluateJavascript(Ljava/lang/String;Landroid/webkit/ValueCallback;)V
    return-void
.end method
"#;
    let smali_sanitized = r#"
.class public Lcom/acme/taint/FileRouter;
.super Ljava/lang/Object;

.method public open(Landroid/net/Uri;)V
    .registers 4
    const-string v0, "f"
    invoke-virtual {p1, v0}, Landroid/net/Uri;->getQueryParameter(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v1
    invoke-static {v1}, Lcom/acme/taint/PathCleaner;->safeRead(Ljava/lang/String;)V
    return-void
.end method
"#;
    let smali_cleaner = r#"
.class public Lcom/acme/taint/PathCleaner;
.super Ljava/lang/Object;

.method public static safeRead(Ljava/lang/String;)V
    .registers 4
    new-instance v0, Ljava/io/File;
    invoke-direct {v0, p0}, Ljava/io/File;-><init>(Ljava/lang/String;)V
    invoke-virtual {v0}, Ljava/io/File;->getCanonicalPath()Ljava/lang/String;
    move-result-object v1
    new-instance v2, Ljava/io/FileInputStream;
    invoke-direct {v2, v1}, Ljava/io/FileInputStream;-><init>(Ljava/lang/String;)V
    return-void
.end method
"#;

    let assembled = dex_core::assemble_smali_to_dex(&[
        smali_activity,
        smali_helper,
        smali_sink,
        smali_sanitized,
        smali_cleaner,
    ])
    .expect("assemble taint dex");
    let manifest_axml = axml_arsc::compile_xml_to_axml(
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.taint">
            <application>
                <activity android:name="com.acme.taint.DeepLinkActivity" android:exported="true" />
            </application>
        </manifest>"#,
        None,
    )
    .expect("axml");
    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_stored("AndroidManifest.xml", &manifest_axml)
        .add_stored("classes.dex", &assembled.dex_bytes);

    let cache = std::env::temp_dir().join(format!("fe-taint-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache);
    let session = ApkSession::from_bytes(apk.build())
        .expect("open")
        .with_cache_dir(cache.clone());
    let report = session.run_security_audit_with_options(&AuditOptions {
        custom_rules_paths: Vec::new(),
        disable_default_rules: true,
    });

    let js_flow = report
        .data
        .taint_flows
        .iter()
        .find(|f| f.sink == "webview_eval_js")
        .expect("must detect 3-hop Intent.getStringExtra -> BridgeHelper -> WebExecutor -> evaluateJavascript");
    assert!(!js_flow.sanitized, "unsafe JS chain must not be marked sanitized");
    assert_eq!(js_flow.severity, "high");
    assert_eq!(js_flow.reachability, "exposed");
    assert!(
        js_flow.hop_count >= 3,
        "expected >= 3 hops across methods: {:?}",
        js_flow.hop_chain
    );

    let file_flow = report
        .data
        .taint_flows
        .iter()
        .find(|f| f.sink == "file_io")
        .expect("must track sanitized Uri.getQueryParameter -> PathCleaner -> FileInputStream");
    assert!(
        file_flow.sanitized,
        "File.getCanonicalPath must mark file_io flow sanitized: {file_flow:?}"
    );
    assert_eq!(file_flow.severity, "low");
    assert!(
        file_flow
            .sanitizers
            .iter()
            .any(|s| s.contains("getCanonicalPath")),
        "expected getCanonicalPath in sanitizers: {:?}",
        file_flow.sanitizers
    );

    let _ = std::fs::remove_dir_all(&cache);
}

#[test]
fn multi_dex_directory_loading_and_frida_trace_script_generation() {
    let smali_1 = r#"
.class public Lcom/acme/dump/Alpha;
.super Ljava/lang/Object;

.method public sign([BLjava/lang/String;I)Ljava/lang/String;
    .registers 6
    return-object p2
.end method
"#;
    let smali_2 = r#"
.class public Lcom/acme/dump/Beta;
.super Ljava/lang/Object;

.method public ping()V
    .registers 2
    return-void
.end method
"#;
    let dex1 = dex_core::assemble_smali_to_dex(&[smali_1]).expect("dex1");
    let dex2 = dex_core::assemble_smali_to_dex(&[smali_2]).expect("dex2");
    let manifest_axml = axml_arsc::compile_xml_to_axml(
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.dump">
            <application />
        </manifest>"#,
        None,
    )
    .expect("axml");

    let dir = std::env::temp_dir().join(format!("fe-dexdir-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join("classes.dex"), &dex1.dex_bytes).expect("write dex1");
    std::fs::write(dir.join("classes2.dex"), &dex2.dex_bytes).expect("write dex2");
    std::fs::write(dir.join("AndroidManifest.xml"), &manifest_axml).expect("write manifest");

    let session = ApkSession::open(&dir)
        .expect("open multi-dex dir")
        .with_cache_dir(dir.join("cache"));
    let inspect = session.inspect();
    assert_eq!(inspect.data.dex_files.len(), 2);
    assert_eq!(
        inspect.data.manifest.as_ref().map(|m| m.package.as_str()),
        Some("com.acme.dump")
    );

    let cls = session
        .classes(ClassesQuery {
            pkg: Some("com.acme.dump".into()),
            limit: 20,
            ..Default::default()
        })
        .expect("list classes");
    let names: Vec<&str> = cls.data.items.iter().map(|c| c.name.as_str()).collect();
    assert!(names.contains(&"com.acme.dump.Alpha"));
    assert!(names.contains(&"com.acme.dump.Beta"));

    let trace = session
        .generate_trace_script("com.acme.dump.Alpha#sign", true)
        .expect("trace script");
    assert_eq!(trace.data.hooked_methods, 1);
    assert!(trace.data.script.contains("Java.use(clsName)"));
    assert!(
        trace
            .data
            .script
            .contains(".overload('[B', 'java.lang.String', 'int')"),
        "expected exact Frida overload descriptor:\n{}",
        trace.data.script
    );
    assert!(trace.data.script.contains("ov.apply(this, arguments)"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn penetrates_embedded_plugin_dex_resolves_resource_xref_and_correlates_chains() {
    // 1. Build a synthetic plugin DEX with a unique class & method inside `assets/plugins/mod_a.jar`
    let plugin_smali = r#"
.class public Lcom/example/plugin/PluginBridge;
.super Ljava/lang/Object;

.method public static openShared(Landroid/content/Context;Ljava/lang/String;Ljava/io/File;)Landroid/net/Uri;
    .registers 4
    invoke-static {p0, p1, p2}, Landroidx/core/content/FileProvider;->getUriForFile(Landroid/content/Context;Ljava/lang/String;Ljava/io/File;)Landroid/net/Uri;
    move-result-object v0
    return-object v0
.end method
"#;
    let plugin_dex = dex_core::assemble_smali_to_dex(&[plugin_smali])
        .expect("assemble plugin dex")
        .dex_bytes;
    let mut plugin_jar = fe_fixtures::SyntheticApkBuilder::new();
    plugin_jar.add_stored("classes.dex", &plugin_dex);

    // 2. Host APK with primary DEX, embedded plugin jar, FileProvider `<root-path>`, and bytecode resource ref
    let mut apk = fe_fixtures::SyntheticApkBuilder::new();
    apk.add_stored(
        "AndroidManifest.xml",
        &fe_fixtures::sample_manifest_axml(false),
    );
    apk.add_deflated("resources.arsc", &fe_fixtures::sample_modern_arsc(false));
    let provider_paths_xml = axml_arsc::compile_xml_to_axml(
        r#"<paths xmlns:android="http://schemas.android.com/apk/res/android"><root-path name="all" path="."/></paths>"#,
        None,
    )
    .expect("compile provider_paths xml");
    apk.add_deflated("res/xml/provider_paths.xml", &provider_paths_xml);
    apk.add_stored("classes.dex", &fe_fixtures::sample_bytecode_dex());
    apk.add_deflated("assets/plugins/mod_a.jar", &plugin_jar.build());

    let dir = std::env::temp_dir().join(format!(
        "fe-plugin-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let session = ApkSession::from_bytes(apk.build())
        .expect("open synthetic apk")
        .with_cache_dir(dir.clone());

    // Inspect reports embedded plugin DEXs
    let inspect = session.inspect();
    assert_eq!(inspect.data.plugin_dex_count, 1);
    assert_eq!(inspect.data.embedded_plugins.len(), 1);
    assert_eq!(inspect.data.embedded_plugins[0].path, "assets/plugins/mod_a.jar");

    // Classes, decompile, and xref all penetrate into `assets/plugins/mod_a.jar!classes.dex`
    let cls = session
        .classes(ClassesQuery {
            query: Some("PluginBridge".into()),
            limit: 10,
            ..Default::default()
        })
        .expect("classes query");
    assert_eq!(cls.data.items.len(), 1);
    assert_eq!(cls.data.items[0].dex, "assets/plugins/mod_a.jar!classes.dex");

    let dec = session
        .decompile("com.example.plugin.PluginBridge", DecompileOptions::default())
        .expect("decompile plugin class");
    assert!(dec.data.result.source_code.contains("getUriForFile"));

    let xr_plugin = session
        .xrefs(XRefQuery {
            to_id: Some("FileProvider#getUriForFile".into()),
            from_id: None,
            kind: Some("call".into()),
            limit: 20,
        })
        .expect("xref into plugin");
    assert!(
        xr_plugin
            .data
            .items
            .iter()
            .any(|x| x.dex == "assets/plugins/mod_a.jar!classes.dex"),
        "expected plugin xref hit, got {:?}",
        xr_plugin.data.items
    );

    // Lean index still answers `xref --to res:0x7f010000` (without explicit `-k resource_ref`)
    let _ = session.build_index_with_mode(false).expect("build lean index");
    let xr_res = session
        .xrefs(XRefQuery {
            to_id: Some("res:0x7f010000".into()),
            from_id: None,
            kind: None,
            limit: 20,
        })
        .expect("resource xref on lean index");
    assert!(
        !xr_res.data.items.is_empty(),
        "expected resource_ref hits even with lean index and no -k flag"
    );

    // Audit correlates broad FileProvider `<root-path>` + `getUriForFile` + embedded plugin
    let audit = session.run_security_audit();
    assert!(
        audit
            .data
            .attack_chains
            .iter()
            .any(|c| c.id == "chain-fileprovider-uri-escalation"),
        "expected FileProvider escalation chain, got {:?}",
        audit.data.attack_chains
    );

    // Verify `axml_arsc::find_axml_resource_refs` works cleanly on binary Manifest AXML
    let manifest_bytes = fe_fixtures::sample_manifest_axml(false);
    let _ = axml_arsc::find_axml_resource_refs(&manifest_bytes, 0x7f01_0000);

    let _ = std::fs::remove_dir_all(&dir);
}
