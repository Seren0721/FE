use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn fe_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fe"))
}

fn write_temp_apk(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join("fe-cli-tests");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{}-{name}", std::process::id()));
    fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn cli_inspect_manifest_classes_outline_end_to_end() {
    let apk = write_temp_apk("valid.apk", &fe_fixtures::minimal_valid_apk());

    // 1. fe inspect
    let out = Command::new(fe_bin())
        .args(["inspect", apk.to_str().unwrap()])
        .output()
        .expect("run fe inspect");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(json["schema_version"], "1.0");
    assert_eq!(json["command"], "inspect");
    assert_eq!(json["data"]["manifest"]["package"], "com.fe.demo");
    assert_eq!(json["data"]["total_class_count"], 3);
    assert_eq!(json["anomalies"].as_array().unwrap().len(), 0);

    // 2. fe manifest --xml
    let out = Command::new(fe_bin())
        .args(["manifest", apk.to_str().unwrap(), "--xml"])
        .output()
        .expect("run fe manifest --xml");
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let xml = json["data"]["xml"].as_str().unwrap();
    assert!(xml.contains("package=\"com.fe.demo\""));
    assert!(xml.contains("fedemo"));

    // 3. fe classes --pkg com.fe.demo.net
    let out = Command::new(fe_bin())
        .args(["classes", apk.to_str().unwrap(), "--pkg", "com.fe.demo.net"])
        .output()
        .expect("run fe classes");
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["data"]["total_matched"], 1);
    assert_eq!(
        json["data"]["items"][0]["name"],
        "com.fe.demo.net.ApiClient"
    );
    assert_eq!(json["data"]["items"][0]["dex"], "classes2.dex");

    // 4. fe outline
    let out = Command::new(fe_bin())
        .args([
            "outline",
            apk.to_str().unwrap(),
            "class:com.fe.demo.ui.MainActivity",
        ])
        .output()
        .expect("run fe outline");
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["data"]["dex"], "classes.dex");
    assert_eq!(
        json["data"]["outline"]["methods"].as_array().unwrap().len(),
        3
    );

    // 5. Missing class returns deterministic exit code 4
    let out = Command::new(fe_bin())
        .args(["outline", apk.to_str().unwrap(), "com.fe.demo.DoesNotExist"])
        .output()
        .expect("run fe outline missing");
    assert_eq!(out.status.code(), Some(4));

    // 6. fe res --id (modern ARSC + AOSP framework ref) & --file (binary XML)
    let out = Command::new(fe_bin())
        .args(["res", apk.to_str().unwrap(), "--id", "0x7f040000"])
        .output()
        .expect("run fe res --id compact");
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["data"]["entry"]["full_name"], "integer/api_timeout_ms");
    assert_eq!(json["data"]["entry"]["values"][0]["display"], "15000");

    let out = Command::new(fe_bin())
        .args([
            "res",
            apk.to_str().unwrap(),
            "--file",
            "res/xml/network_security_config.xml",
        ])
        .output()
        .expect("run fe res --file");
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        json["data"]["xml"]
            .as_str()
            .unwrap()
            .contains("cleartextTrafficPermitted=\"false\"")
    );

    // 7. fe sign (v1 + v2 verified)
    let out = Command::new(fe_bin())
        .args(["sign", apk.to_str().unwrap()])
        .output()
        .expect("run fe sign");
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["data"]["content_digest_verified"], true);
    assert_eq!(
        json["data"]["signers"][0]["certificates"][0]["subject"],
        "CN=FE Demo Signer, O=FE Project"
    );

    // 8. fe disasm --cfg
    let out = Command::new(fe_bin())
        .args([
            "disasm",
            apk.to_str().unwrap(),
            "com.fe.demo.SyncService#onBind",
            "--cfg",
        ])
        .output()
        .expect("run fe disasm");
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let smali = json["data"]["methods"][0]["smali"].as_str().unwrap();
    assert!(smali.contains("const/4"));
    assert!(smali.contains("return-object"));
    assert!(json["data"]["methods"][0]["cfg"]["blocks"].is_array());

    // 9. fe native (ELF64 hardening, JNI bindings, zero-disk strings)
    let out = Command::new(fe_bin())
        .args([
            "native",
            apk.to_str().unwrap(),
            "--member",
            "lib/arm64-v8a/libdemo.so",
            "--strings",
        ])
        .output()
        .expect("run fe native");
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["data"]["metadata"]["has_jni_onload"], true);
    assert_eq!(json["data"]["metadata"]["hardening"]["relro"], "full");
    assert_eq!(
        json["data"]["metadata"]["jni_bindings"][0]["class_name"],
        "com.fe.demo.ui.MainActivity"
    );
    assert!(
        json["data"]["strings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["value"] == "FE_NATIVE_BANNER_v1")
    );

    let _ = fs::remove_file(apk);
}

#[test]
fn cli_recovers_malformed_apk_and_enforces_max_bytes_spill() {
    let apk = write_temp_apk("malformed.apk", &fe_fixtures::malformed_tolerant_apk());
    let spill_dir = std::env::temp_dir().join(format!("fe-spill-test-{}", std::process::id()));

    let out = Command::new(fe_bin())
        .args([
            "--max-bytes",
            "256",
            "--spill-dir",
            spill_dir.to_str().unwrap(),
            "inspect",
            apk.to_str().unwrap(),
        ])
        .output()
        .expect("run fe inspect with max-bytes");
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["partial"], true);
    let spill_path = json["full_result_path"].as_str().expect("spill path");
    let full_raw = fs::read_to_string(spill_path).expect("read spill file");
    let full_json: Value = serde_json::from_str(&full_raw).unwrap();
    assert_eq!(full_json["data"]["manifest"]["package"], "com.fe.demo");
    assert!(!full_json["anomalies"].as_array().unwrap().is_empty());

    let _ = fs::remove_file(apk);
    let _ = fs::remove_dir_all(spill_dir);
}

#[test]
fn cli_workspace_index_xrefs_search_annotations_and_mcp_stdio() {
    use std::io::Write;
    use std::process::Stdio;

    let apk = write_temp_apk("indexed.apk", &fe_fixtures::minimal_valid_apk());
    let cache_dir = std::env::temp_dir().join(format!("fe-cache-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&cache_dir);

    // 1. Cold FTS5 search builds SQLite index (cache_hit = false)
    let out = Command::new(fe_bin())
        .args([
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "search",
            apk.to_str().unwrap(),
            "FE_NATIVE_BANNER",
        ])
        .output()
        .expect("run cold search");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["stats"]["cache_hit"], false);
    assert!(json["data"]["total"].as_u64().unwrap() >= 1);

    // 2. Warm XRef query hits SQLite cache immediately (cache_hit = true) and finds JNI binding!
    let out = Command::new(fe_bin())
        .args([
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "xref",
            apk.to_str().unwrap(),
            "--to",
            "class:com.fe.demo.ui.MainActivity",
            "--kind",
            "jni",
        ])
        .output()
        .expect("run warm xref");
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["stats"]["cache_hit"], true);
    assert_eq!(json["data"]["total"], 1);
    assert!(
        json["data"]["items"][0]["from_id"]
            .as_str()
            .unwrap()
            .contains("Java_com_fe_demo_ui_MainActivity_nativeSign")
    );

    // 3. Collaborative annotation write + list
    let out = Command::new(fe_bin())
        .args([
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "annotate",
            apk.to_str().unwrap(),
            "rename",
            "--id",
            "class:com.fe.demo.net.ApiClient",
            "--value",
            "HttpGateway",
            "--author",
            "ai",
        ])
        .output()
        .expect("run annotate rename");
    assert!(out.status.success());

    // 4. Stdio MCP Server end-to-end JSON-RPC 2.0 check
    let mut child = Command::new(fe_bin())
        .args([
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "mcp",
            "--apk",
            apk.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn fe mcp");

    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
            .unwrap();
        stdin
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n")
            .unwrap();
        stdin
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"fe_annotate\",\"arguments\":{\"action\":\"list\"}}}\n",
            )
            .unwrap();
    }
    let output = child.wait_with_output().expect("wait fe mcp");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid jsonrpc line"))
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "fe");
    assert!(lines[1]["result"]["tools"].as_array().unwrap().len() >= 12);
    let ann_text = lines[2]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(ann_text.contains("HttpGateway"));

    let _ = fs::remove_file(apk);
    let _ = fs::remove_dir_all(&cache_dir);
}

#[test]
fn cli_decompile_end_to_end_with_cache_and_annotations() {
    let apk = write_temp_apk("decompile.apk", &fe_fixtures::decompile_test_apk());
    let cache_dir = std::env::temp_dir().join(format!("fe-decomp-cache-{}", std::process::id()));
    let _ = fs::remove_dir_all(&cache_dir);

    // 1. Cold decompile (cache_hit = false) with resource ID inlining
    let out = Command::new(fe_bin())
        .args([
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "decompile",
            apk.to_str().unwrap(),
            "com.fe.demo.Logic",
        ])
        .output()
        .expect("run cold decompile");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["stats"]["cache_hit"], false);
    let src = json["data"]["result"]["source_code"].as_str().unwrap();
    assert!(src.contains("if (i != 0)"), "got:\n{src}");
    assert!(src.contains(" < i; ") && src.contains("++)"), "got:\n{src}");
    assert!(src.contains("@string/app_name"));

    // 2. Warm decompile hits SQLite decompile_cache (cache_hit = true)
    let out = Command::new(fe_bin())
        .args([
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "decompile",
            apk.to_str().unwrap(),
            "com.fe.demo.Logic",
        ])
        .output()
        .expect("run warm decompile");
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["stats"]["cache_hit"], true);

    // 3. Rename class via annotate -> decompile reflects new name live!
    let out = Command::new(fe_bin())
        .args([
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "annotate",
            apk.to_str().unwrap(),
            "rename",
            "--id",
            "class:com.fe.demo.Logic",
            "--value",
            "TokenEngine",
        ])
        .output()
        .expect("annotate rename");
    assert!(out.status.success());

    let out = Command::new(fe_bin())
        .args([
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "decompile",
            apk.to_str().unwrap(),
            "com.fe.demo.Logic",
        ])
        .output()
        .expect("decompile with rename overlay");
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let src = json["data"]["result"]["source_code"].as_str().unwrap();
    assert!(src.contains("public class TokenEngine"));

    let _ = fs::remove_file(apk);
    let _ = fs::remove_dir_all(&cache_dir);
}

#[test]
fn cli_text_mode_and_no_dex_coverage_gap() {
    let apk = write_temp_apk("nodex.apk", &fe_fixtures::no_dex_apk());
    let out = Command::new(fe_bin())
        .args(["--format", "text", "inspect", apk.to_str().unwrap()])
        .output()
        .expect("run fe inspect text");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Package: com.fe.demo"));
    assert!(!stdout.contains("Some("));
    assert!(stdout.contains("no_standard_dex_found"));
    let _ = fs::remove_file(apk);
}

#[test]
fn cli_crypto_decode_notes_roundtrip_and_standalone_mcp_crypto() {
    use std::io::Write;
    use std::process::Stdio;

    // 1) fe decode via stdin ("-") on Gzip-Base64 payload
    let mut child = Command::new(fe_bin())
        .args(["decode", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn fe decode");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"H4sIAAAAAAAC/6tWys9WsiopKk3VUcotTleyUspIzcnJV0hLVaoFANlfjgEcAAAA\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let variants = json["data"]["variants"].as_array().unwrap();
    assert!(variants.iter().any(|v| {
        v["id"].as_str() == Some("gzip")
            && v["output"]
                .as_str()
                .is_some_and(|s| s.contains("\"msg\": \"hello fe\""))
    }));

    // 2) fe crypto AES-128-CBC decrypt & DES-CBC decrypt against OpenSSL vectors
    let out = Command::new(fe_bin())
        .args([
            "crypto",
            "aes",
            "1N4KYNGgacGp/xCuPvZcC/w7KCcrMVOxiHa5XCuL1euBIWDoNk1qDr3QqtpAUMSU",
            "--key",
            "0123456789abcdef",
            "--iv",
            "abcdef0123456789",
            "--mode",
            "cbc",
        ])
        .output()
        .expect("fe crypto aes");
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        json["data"]["utf8"].as_str(),
        Some("FE reverse engineering payload 123!")
    );

    let out = Command::new(fe_bin())
        .args([
            "crypto",
            "des",
            "6us5i8/29govJMqSqhf6l+0qwafBH4DcuX2BhCZ5OIKI5jWtUaEAtg==",
            "--key",
            "12345678",
            "--iv",
            "87654321",
            "--mode",
            "cbc",
        ])
        .output()
        .expect("fe crypto des");
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        json["data"]["utf8"].as_str(),
        Some("FE reverse engineering payload 123!")
    );

    // 3) fe annotate export -> import round-trip (.fe-notes.json)
    let apk = write_temp_apk("notes_sync.apk", &fe_fixtures::minimal_valid_apk());
    let cache_a = std::env::temp_dir().join(format!("fe-notes-a-{}", std::process::id()));
    let cache_b = std::env::temp_dir().join(format!("fe-notes-b-{}", std::process::id()));
    let notes_file = std::env::temp_dir().join(format!("fe-notes-{}.json", std::process::id()));
    let _ = fs::remove_dir_all(&cache_a);
    let _ = fs::remove_dir_all(&cache_b);
    let _ = fs::remove_file(&notes_file);

    assert!(
        Command::new(fe_bin())
            .args([
                "--cache-dir",
                cache_a.to_str().unwrap(),
                "annotate",
                apk.to_str().unwrap(),
                "comment",
                "--id",
                "class:com.fe.demo.Logic",
                "--value",
                "core logic reviewed",
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        Command::new(fe_bin())
            .args([
                "--cache-dir",
                cache_a.to_str().unwrap(),
                "annotate",
                apk.to_str().unwrap(),
                "export",
                "--output",
                notes_file.to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(notes_file.exists());

    let imp = Command::new(fe_bin())
        .args([
            "--cache-dir",
            cache_b.to_str().unwrap(),
            "annotate",
            apk.to_str().unwrap(),
            "import",
            "--file",
            notes_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(imp.status.success());
    let imp_json: Value = serde_json::from_slice(&imp.stdout).unwrap();
    assert_eq!(imp_json["data"]["imported"].as_u64(), Some(1));

    // 4) Standalone MCP tools/list (20 tools) + fe_crypto call without apk
    let mut mcp = Command::new(fe_bin())
        .args(["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn fe mcp");
    {
        let stdin = mcp.stdin.as_mut().unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list"}}"#).unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"fe_crypto","arguments":{{"algorithm":"rc4","input":"1021bf0420","input_format":"hex","key":"Wiki"}}}}}}"#
        )
        .unwrap();
    }
    let mcp_out = mcp.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let lines: Vec<String> = String::from_utf8_lossy(&mcp_out.stdout)
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(lines.len(), 2);
    let list_resp: Value = serde_json::from_str(&lines[0]).unwrap();
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 26);
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("fe_native_disasm"))
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("fe_native_script"))
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("fe_trace"))
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("fe_crypto"))
    );
    assert!(tools.iter().any(|t| t["name"].as_str() == Some("fe_size")));
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("fe_dexdump"))
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("fe_il2cpp"))
    );
    assert!(
        tools
            .iter()
            .find(|t| t["name"].as_str() == Some("fe_strings"))
            .and_then(|t| t["inputSchema"]["properties"].get("decrypt"))
            .is_some()
    );

    let call_resp: Value = serde_json::from_str(&lines[1]).unwrap();
    let inner_text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
    let inner_json: Value = serde_json::from_str(inner_text).unwrap();
    assert_eq!(inner_json["data"]["utf8"].as_str(), Some("pedia"));

    let _ = fs::remove_file(apk);
    let _ = fs::remove_file(notes_file);
    let _ = fs::remove_dir_all(cache_a);
    let _ = fs::remove_dir_all(cache_b);
}

#[test]
fn cli_full_toolchain_parity_size_dexdump_xml_repack_resign() {
    let apk = write_temp_apk("parity_base.apk", &fe_fixtures::minimal_valid_apk());
    let work_dir = std::env::temp_dir().join(format!("fe-parity-work-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir).unwrap();

    // 1. fe size (apkanalyzer parity)
    let out = Command::new(fe_bin())
        .args(["size", apk.to_str().unwrap()])
        .output()
        .expect("fe size");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let size_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(size_json["data"]["entry_count"].as_u64().unwrap() >= 4);
    assert!(
        !size_json["data"]["categories"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(size_json["data"]["dex_limits"].as_array().unwrap().len(), 2);

    // 2. fe dexdump (dexdump parity: Adler32 + SHA-1 integrity verification)
    let out = Command::new(fe_bin())
        .args(["dexdump", apk.to_str().unwrap()])
        .output()
        .expect("fe dexdump");
    assert!(out.status.success());
    let dd_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(dd_json["data"]["total_dex"].as_u64(), Some(2));
    assert_eq!(dd_json["data"]["all_intact"].as_bool(), Some(true));
    assert_eq!(
        dd_json["data"]["dex_files"][0]["integrity"]["adler32_valid"].as_bool(),
        Some(true)
    );
    assert_eq!(
        dd_json["data"]["dex_files"][0]["integrity"]["sha1_valid"].as_bool(),
        Some(true)
    );

    // 3. fe disasm --raw-hex (16-bit raw Dalvik hex words column)
    let out = Command::new(fe_bin())
        .args([
            "disasm",
            apk.to_str().unwrap(),
            "com.fe.demo.SyncService#onBind",
            "--raw-hex",
        ])
        .output()
        .expect("fe disasm --raw-hex");
    assert!(out.status.success());
    let dis_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let smali = dis_json["data"]["methods"][0]["smali"].as_str().unwrap();
    assert!(smali.contains("0012"), "expected raw hex unit in:\n{smali}");

    // 4. fe xml-compile (plain XML -> binary AXML)
    let plain_xml = work_dir.join("AndroidManifest.xml");
    let compiled_axml = work_dir.join("AndroidManifest.bin.xml");
    fs::write(
        &plain_xml,
        r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.fe.patched"
    android:versionCode="99"
    android:versionName="9.9.0">
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:label="FE Patched" android:debuggable="true">
        <activity android:name=".MainActivity" android:exported="true" />
    </application>
</manifest>"#,
    )
    .unwrap();

    let out = Command::new(fe_bin())
        .args([
            "xml-compile",
            plain_xml.to_str().unwrap(),
            "--out",
            compiled_axml.to_str().unwrap(),
            "--apk",
            apk.to_str().unwrap(),
        ])
        .output()
        .expect("fe xml-compile");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let axml_bytes = fs::read(&compiled_axml).unwrap();
    assert_eq!(&axml_bytes[..2], &0x0003u16.to_le_bytes());

    // 5. fe repack --overlay <dir> --out <new.apk> --sign -> fe sign + fe inspect
    //    (auto-compiles plain AndroidManifest.xml overlay -> binary AXML, zipaligns, signs v1+v2!)
    let overlay_dir = work_dir.join("overlay");
    fs::create_dir_all(&overlay_dir).unwrap();
    fs::copy(&plain_xml, overlay_dir.join("AndroidManifest.xml")).unwrap();
    fs::create_dir_all(overlay_dir.join("assets")).unwrap();
    fs::write(overlay_dir.join("assets/hello.txt"), b"fe-overlay").unwrap();

    let key = apk_container::RsaPrivateKey::generate(512).expect("512-bit test key");
    let cert_der = key
        .build_self_signed_x509_der("FE CLI E2E Signer")
        .expect("self-signed cert");
    let key_pem_path = work_dir.join("test.key.pem");
    let cert_der_path = work_dir.join("test.cert.der");
    fs::write(&key_pem_path, key.to_pkcs1_pem()).unwrap();
    fs::write(&cert_der_path, &cert_der).unwrap();

    let rebuilt_apk = work_dir.join("rebuilt-signed.apk");
    let out = Command::new(fe_bin())
        .args([
            "repack",
            apk.to_str().unwrap(),
            "--overlay",
            overlay_dir.to_str().unwrap(),
            "--out",
            rebuilt_apk.to_str().unwrap(),
            "--sign",
            "--key",
            key_pem_path.to_str().unwrap(),
            "--cert",
            cert_der_path.to_str().unwrap(),
        ])
        .output()
        .expect("fe repack --sign");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let repack_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        repack_json["data"]["compiled_xml_files"][0].as_str(),
        Some("AndroidManifest.xml")
    );
    assert_eq!(
        repack_json["data"]["sign"]["content_digest_verified"].as_bool(),
        Some(true)
    );
    assert_eq!(
        repack_json["data"]["sign"]["crypto_signature_verified"].as_bool(),
        Some(true)
    );

    // Inspect rebuilt APK to confirm compiled Manifest took effect & original APK was untouched!
    let insp_rebuilt = Command::new(fe_bin())
        .args(["inspect", rebuilt_apk.to_str().unwrap()])
        .output()
        .expect("inspect rebuilt");
    assert!(insp_rebuilt.status.success());
    let insp_json: Value = serde_json::from_slice(&insp_rebuilt.stdout).unwrap();
    assert_eq!(
        insp_json["data"]["manifest"]["package"].as_str(),
        Some("com.fe.patched")
    );
    assert_eq!(
        insp_json["data"]["manifest"]["debuggable"].as_bool(),
        Some(true)
    );

    let sign_check = Command::new(fe_bin())
        .args(["sign", rebuilt_apk.to_str().unwrap()])
        .output()
        .expect("fe sign rebuilt");
    assert!(sign_check.status.success());
    let sign_json: Value = serde_json::from_slice(&sign_check.stdout).unwrap();
    assert_eq!(sign_json["data"]["content_digest_verified"], true);
    assert_eq!(sign_json["data"]["crypto_signature_verified"], true);

    let _ = fs::remove_file(apk);
    let _ = fs::remove_dir_all(work_dir);
}

#[test]
fn cli_short_flags_aliases_env_format_audit_filters_and_completions() {
    let apk = write_temp_apk("ergo.apk", &fe_fixtures::minimal_valid_apk());

    // 1. -t shorthand + short alias `i` (inspect)
    let out = Command::new(fe_bin())
        .args(["-t", "i", apk.to_str().unwrap()])
        .output()
        .expect("fe -t i");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Package: com.fe.demo"), "output:\n{text}");

    // 2. FE_FORMAT=text env + alias `man -x`
    let out = Command::new(fe_bin())
        .env("FE_FORMAT", "text")
        .args(["man", apk.to_str().unwrap(), "-x"])
        .output()
        .expect("FE_FORMAT=text fe man -x");
    assert!(out.status.success());
    let xml = String::from_utf8_lossy(&out.stdout);
    assert!(xml.contains("package=\"com.fe.demo\""));

    // 3. `dd` alias + `dis -x` + `audit -s high -r --summary`
    let out = Command::new(fe_bin())
        .args(["-t", "dd", apk.to_str().unwrap()])
        .output()
        .expect("fe -t dd");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("全部完整: 是"));

    let out = Command::new(fe_bin())
        .args([
            "-t",
            "audit",
            apk.to_str().unwrap(),
            "-s",
            "high",
            "-r",
            "--summary",
        ])
        .output()
        .expect("fe -t audit --summary");
    assert!(out.status.success());
    let audit_txt = String::from_utf8_lossy(&out.stdout);
    assert!(audit_txt.contains("FE 深度静态安全审计"));
    assert!(!audit_txt.contains("[攻击面线索表"));

    // 4. Shell completions (zsh / bash / fish / powershell)
    for sh in ["zsh", "bash", "fish", "powershell"] {
        let out = Command::new(fe_bin())
            .args(["completions", sh])
            .output()
            .expect("fe completions");
        assert!(out.status.success());
        assert!(!out.stdout.is_empty());
    }

    let _ = fs::remove_file(apk);
}

#[test]
fn cli_smali_asm_overlay_dex_patch_and_ecdsa_jks_signing_roundtrip() {
    use apk_container::keystore::build_jks_v2_bytes;
    use apk_container::{EcCurve, EcPrivateKey};

    let apk = write_temp_apk("smali_base.apk", &fe_fixtures::minimal_valid_apk());
    let work_dir = std::env::temp_dir().join(format!(
        "fe-smali-ecdsa-e2e-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let overlay_dir = work_dir.join("overlay");
    let smali_dir = overlay_dir.join("smali/com/fe/demo/ui");
    fs::create_dir_all(&smali_dir).unwrap();

    // 1. Standalone `fe asm` (smali-asm) compiles a .smali class to DEX 035
    let patched_smali = r#"
.class public final Lcom/fe/demo/ui/MainActivity;
.super Landroid/app/Activity;
.source "MainActivity.java"

.method public constructor <init>()V
    .locals 0
    invoke-direct {p0}, Landroid/app/Activity;-><init>()V
    return-void
.end method

.method public static getStatus()Ljava/lang/String;
    .registers 1
    const-string v0, "PATCHED_BY_FE_SMALI_ASM"
    return-object v0
.end method
"#;
    let smali_path = smali_dir.join("MainActivity.smali");
    fs::write(&smali_path, patched_smali).unwrap();

    let standalone_dex = work_dir.join("standalone.dex");
    let asm_out = Command::new(fe_bin())
        .args([
            "asm",
            smali_path.to_str().unwrap(),
            "-o",
            standalone_dex.to_str().unwrap(),
        ])
        .output()
        .expect("fe asm");
    assert!(
        asm_out.status.success(),
        "fe asm failed: {}",
        String::from_utf8_lossy(&asm_out.stderr)
    );
    let asm_json: Value = serde_json::from_slice(&asm_out.stdout).unwrap();
    assert_eq!(asm_json["data"]["smali_files_count"], 1);
    assert_eq!(asm_json["data"]["method_count"], 2);

    // Verify standalone DEX via `fe dexdump`
    let dd_out = Command::new(fe_bin())
        .args(["dd", standalone_dex.to_str().unwrap()])
        .output()
        .expect("fe dd standalone dex");
    assert!(dd_out.status.success());
    let dd_json: Value = serde_json::from_slice(&dd_out.stdout).unwrap();
    assert_eq!(dd_json["data"]["all_intact"], true);

    // 2. Build a real ECDSA P-256 Java KeyStore (.jks) with separate store/key passwords
    let ec = EcPrivateKey::generate(EcCurve::P256).expect("gen EC P-256");
    let ec_cert = ec
        .build_self_signed_x509_der("FE E2E ECDSA")
        .expect("EC cert");
    let jks_bytes = build_jks_v2_bytes(
        "fe_ec",
        "storepass123",
        "keypass456",
        &ec.to_pkcs8_der(),
        &ec_cert,
    )
    .expect("build JKS");
    let jks_path = work_dir.join("fe-ecdsa.jks");
    fs::write(&jks_path, &jks_bytes).unwrap();

    // 3. `fe repack --overlay` auto-assembles `.smali`, strips old MainActivity from base classes.dex,
    //    appends new classesN.dex, zipaligns, and signs with ECDSA P-256 from the .jks!
    let patched_apk = work_dir.join("patched_ecdsa.apk");
    let repack_out = Command::new(fe_bin())
        .args([
            "repack",
            apk.to_str().unwrap(),
            "-O",
            overlay_dir.to_str().unwrap(),
            "-o",
            patched_apk.to_str().unwrap(),
            "-s",
            "--ks",
            jks_path.to_str().unwrap(),
            "--ks-pass",
            "storepass123",
            "--key-pass",
            "keypass456",
            "--ks-alias",
            "fe_ec",
        ])
        .output()
        .expect("fe repack with smali + ec jks");
    assert!(
        repack_out.status.success(),
        "fe repack failed: {}",
        String::from_utf8_lossy(&repack_out.stderr)
    );
    let repack_json: Value = serde_json::from_slice(&repack_out.stdout).unwrap();
    assert_eq!(
        repack_json["data"]["assembled_smali_classes"],
        serde_json::json!(["Lcom/fe/demo/ui/MainActivity;"])
    );
    let patched_dexes = repack_json["data"]["patched_dex_files"]
        .as_array()
        .expect("patched_dex_files array");
    assert!(
        patched_dexes.len() >= 2,
        "expected both stripped base DEX and appended patched DEX: {patched_dexes:?}"
    );
    assert_eq!(repack_json["data"]["sign"]["content_digest_verified"], true);
    assert_eq!(
        repack_json["data"]["sign"]["crypto_signature_verified"],
        true
    );

    // 4. Verify patched APK: all DEXs intact + decompiler sees new code + ECDSA signature verified!
    let dd_patched = Command::new(fe_bin())
        .args(["dd", patched_apk.to_str().unwrap()])
        .output()
        .expect("fe dd patched");
    assert!(dd_patched.status.success());
    let dd_patched_json: Value = serde_json::from_slice(&dd_patched.stdout).unwrap();
    assert_eq!(dd_patched_json["data"]["all_intact"], true);

    let dec_patched = Command::new(fe_bin())
        .args([
            "-t",
            "dec",
            patched_apk.to_str().unwrap(),
            "com.fe.demo.ui.MainActivity",
        ])
        .output()
        .expect("fe dec patched");
    assert!(dec_patched.status.success());
    let dec_txt = String::from_utf8_lossy(&dec_patched.stdout);
    assert!(
        dec_txt.contains("PATCHED_BY_FE_SMALI_ASM"),
        "expected patched Smali code in decompiled output:\n{dec_txt}"
    );

    let sign_out = Command::new(fe_bin())
        .args(["sign", patched_apk.to_str().unwrap()])
        .output()
        .expect("fe sign patched");
    assert!(sign_out.status.success());
    let sign_json: Value = serde_json::from_slice(&sign_out.stdout).unwrap();
    assert_eq!(sign_json["data"]["content_digest_verified"], true);
    assert_eq!(sign_json["data"]["crypto_signature_verified"], true);

    let _ = fs::remove_file(apk);
    let _ = fs::remove_dir_all(work_dir);
}

#[test]
fn cli_arsc_patch_and_repack_values_xml_end_to_end() {
    let apk = write_temp_apk("arsc_base.apk", &fe_fixtures::minimal_valid_apk());
    let work_dir = std::env::temp_dir().join(format!(
        "fe-arsc-e2e-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let values_zh = work_dir.join("overlay/res/values-zh-rCN");
    fs::create_dir_all(&values_zh).unwrap();
    fs::write(
        values_zh.join("strings.xml"),
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n  <string name=\"app_name\">FE 终极补丁版</string>\n</resources>\n",
    )
    .unwrap();

    // 1. Standalone `fe ap` (arsc-patch) directly on APK
    let out_arsc = work_dir.join("patched.arsc");
    let ap_out = Command::new(fe_bin())
        .args([
            "ap",
            apk.to_str().unwrap(),
            "--set",
            "string/app_name@zh-rCN=独立补丁名",
            "--set",
            "bool/enable_tls_pin=false",
            "-o",
            out_arsc.to_str().unwrap(),
        ])
        .output()
        .expect("fe ap");
    assert!(
        ap_out.status.success(),
        "fe ap failed: {}",
        String::from_utf8_lossy(&ap_out.stderr)
    );
    let ap_json: Value = serde_json::from_slice(&ap_out.stdout).unwrap();
    assert_eq!(ap_json["data"]["applied"].as_array().unwrap().len(), 2);
    assert!(out_arsc.is_file());

    // 2. Full `fe repack` combining overlay `res/values-zh-rCN/strings.xml` + inline `--set-res`
    let rebuilt_apk = work_dir.join("arsc_rebuilt.apk");
    let repack_out = Command::new(fe_bin())
        .args([
            "repack",
            apk.to_str().unwrap(),
            "-O",
            work_dir.join("overlay").to_str().unwrap(),
            "--set-res",
            "bool/enable_tls_pin=false",
            "--set-res",
            "integer/api_timeout_ms=9999",
            "-o",
            rebuilt_apk.to_str().unwrap(),
        ])
        .output()
        .expect("fe repack with arsc overlay + --set-res");
    assert!(
        repack_out.status.success(),
        "fe repack failed: {}",
        String::from_utf8_lossy(&repack_out.stderr)
    );
    let repack_json: Value = serde_json::from_slice(&repack_out.stdout).unwrap();
    assert_eq!(
        repack_json["data"]["patched_arsc_entries"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // 3. Inspect & query resources in the rebuilt APK to prove values took effect cleanly!
    let res_out = Command::new(fe_bin())
        .args(["res", rebuilt_apk.to_str().unwrap(), "-q", "app_name"])
        .output()
        .expect("fe res app_name");
    assert!(res_out.status.success());
    let res_txt = String::from_utf8_lossy(&res_out.stdout);
    assert!(
        res_txt.contains("FE 终极补丁版"),
        "expected patched app_name in rebuilt APK:\n{res_txt}"
    );

    let bool_out = Command::new(fe_bin())
        .args(["res", rebuilt_apk.to_str().unwrap(), "-i", "0x7f030001"])
        .output()
        .expect("fe res bool");
    assert!(bool_out.status.success());
    let bool_txt = String::from_utf8_lossy(&bool_out.stdout);
    assert!(
        bool_txt.contains("\"false\""),
        "expected bool=false:\n{bool_txt}"
    );

    let int_out = Command::new(fe_bin())
        .args(["res", rebuilt_apk.to_str().unwrap(), "-i", "0x7f040000"])
        .output()
        .expect("fe res int");
    assert!(int_out.status.success());
    let int_txt = String::from_utf8_lossy(&int_out.stdout);
    assert!(int_txt.contains("9999"), "expected integer=9999:\n{int_txt}");

    let _ = fs::remove_file(apk);
    let _ = fs::remove_dir_all(work_dir);
}

#[test]
fn classes_short_filter_flag_and_batch_decompile_work() {
    let apk = write_temp_apk("cli_ergonomics.apk", &fe_fixtures::minimal_valid_apk());

    // 1. `classes -f <filter>` short alias
    let cls_out = Command::new(fe_bin())
        .args(["--no-cache", "classes", apk.to_str().unwrap(), "-f", "Main"])
        .output()
        .expect("fe classes -f");
    assert!(
        cls_out.status.success(),
        "classes -f failed: {}",
        String::from_utf8_lossy(&cls_out.stderr)
    );
    let cls_json: serde_json::Value =
        serde_json::from_slice(&cls_out.stdout).expect("parse classes json");
    assert!(
        cls_json["data"]["items"].as_array().is_some_and(|a| !a.is_empty()),
        "expected matching classes for -f Main: {cls_json}"
    );

    // 2. Batch `decompile <target1> <target2>` (gracefully handles missing target alongside valid one)
    let first_cls = cls_json["data"]["items"][0]["name"]
        .as_str()
        .expect("first class name")
        .to_string();
    let dec_out = Command::new(fe_bin())
        .args([
            "--no-cache",
            "decompile",
            apk.to_str().unwrap(),
            &first_cls,
            "com.does.not.Exist",
        ])
        .output()
        .expect("fe batch decompile");
    assert!(
        dec_out.status.success(),
        "batch decompile failed: {}",
        String::from_utf8_lossy(&dec_out.stderr)
    );
    let dec_json: serde_json::Value =
        serde_json::from_slice(&dec_out.stdout).expect("parse batch decompile json");
    assert_eq!(dec_json["command"], "decompile_batch");
    assert_eq!(dec_json["data"]["count"], 2);
    assert_eq!(dec_json["data"]["succeeded"], 1);
    assert_eq!(dec_json["data"]["failed"], 1);

    let _ = fs::remove_file(apk);
}

#[test]
fn cli_manifest_xml_resolves_resource_refs_and_unescapes_entities() {
    use fe_fixtures::{AxmlAttrSpec, AxmlVal, SyntheticApkBuilder, SyntheticAxmlBuilder};

    // Binary AXML + resources.arsc: `android:versionName` is a typed reference to
    // `string/app_name` (0x7f010000 -> "FE Demo"), and escaped XML entities appear
    // both in an attribute value and in a CDATA text node.
    let mut axml = SyntheticAxmlBuilder::new();
    axml.start(
        "manifest",
        vec![
            AxmlAttrSpec {
                android_ns: false,
                name: "package".into(),
                res_id: None,
                value: AxmlVal::Str("system.operating.dominance.proj".into()),
            },
            AxmlAttrSpec {
                android_ns: true,
                name: "versionCode".into(),
                res_id: Some(0x0101_021b),
                value: AxmlVal::IntDec(1),
            },
            AxmlAttrSpec {
                android_ns: true,
                name: "versionName".into(),
                res_id: Some(0x0101_021c),
                value: AxmlVal::Ref(0x7f01_0000),
            },
            AxmlAttrSpec {
                android_ns: false,
                name: "escapedAttr".into(),
                res_id: None,
                value: AxmlVal::Str("&quot;1.0&quot; &amp; &lt;tag&gt; &apos;x&apos;".into()),
            },
        ],
    )
    .cdata("android:versionCode=&quot;1&quot; android:versionName=&quot;1.0&quot; &gt;")
    .end("manifest");

    let apk_bytes = SyntheticApkBuilder::new()
        .add_stored("AndroidManifest.xml", &axml.build())
        .add_stored("resources.arsc", &fe_fixtures::sample_modern_arsc(false))
        .build();
    let apk = write_temp_apk("manifest-refs.apk", &apk_bytes);

    let out = Command::new(fe_bin())
        .args(["-t", "man", apk.to_str().unwrap(), "-x"])
        .output()
        .expect("fe -t man app.apk -x");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let xml = String::from_utf8_lossy(&out.stdout);

    // Resource reference resolved to its concrete ARSC string value.
    assert!(
        xml.contains(r#"android:versionName="FE Demo""#),
        "expected plaintext versionName, got:\n{xml}"
    );
    assert!(
        !xml.contains("@string/app_name"),
        "unexpected symbolic @string reference:\n{xml}"
    );

    // XML entities decoded once, never double-escaped into `&amp;quot;` etc.
    assert!(
        !xml.contains("&amp;quot;") && !xml.contains("&amp;amp;"),
        "entities were double-escaped:\n{xml}"
    );
    assert!(
        xml.contains(r#"escapedAttr="&quot;1.0&quot; &amp; &lt;tag&gt; &apos;x&apos;""#),
        "attribute entities not escaped correctly:\n{xml}"
    );
    assert!(
        xml.contains(r#"android:versionCode="1" android:versionName="1.0" >"#),
        "CDATA entities were not unescaped:\n{xml}"
    );
}
