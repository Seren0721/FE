//! Pre-classified DEX method/string SAST bitflag tables (`u128` method flags, `u32` string flags).

use super::helpers::{is_sensitive_credential_storage_key, is_url_prefix_without_trailing_slash};
use crate::DexFile;
use std::collections::HashMap;

pub(super) const M_PENDING_INTENT_GET: u128 = 1 << 0;
pub(super) const M_INTENT_EXPLICIT: u128 = 1 << 1;
pub(super) const M_ZIP_ENTRY_NAME: u128 = 1 << 2;
pub(super) const M_FILE_WRITE: u128 = 1 << 3;
pub(super) const M_FILE_CTOR: u128 = 1 << 4;
pub(super) const M_CANONICAL_PATH: u128 = 1 << 5;
pub(super) const M_URI_LAST_SEGMENT: u128 = 1 << 6;
pub(super) const M_URI_CREATE: u128 = 1 << 7;
pub(super) const M_FILE_INPUT_STREAM: u128 = 1 << 8;
pub(super) const M_WEB_PERM_GRANT: u128 = 1 << 9;
pub(super) const M_WEB_MIXED_CONTENT: u128 = 1 << 10;
pub(super) const M_WEB_JS_BRIDGE: u128 = 1 << 11;
pub(super) const M_WEB_FILE_ACCESS: u128 = 1 << 12;
pub(super) const M_WEB_DEBUG: u128 = 1 << 13;
pub(super) const M_SSL_PROCEED: u128 = 1 << 14;
pub(super) const M_INTENT_PARSE_URI: u128 = 1 << 15;
pub(super) const M_CLASS_FOR_NAME: u128 = 1 << 16;
pub(super) const M_START_ACTIVITY: u128 = 1 << 17;
pub(super) const M_SQL_EXEC: u128 = 1 << 18;
pub(super) const M_STR_CONCAT: u128 = 1 << 19;
pub(super) const M_OBJ_READ_OBJ: u128 = 1 << 20;
pub(super) const M_GET_SERIALIZABLE: u128 = 1 << 21;
pub(super) const M_XML_FACTORY: u128 = 1 << 22;
pub(super) const M_XML_SET_FEATURE: u128 = 1 << 23;
pub(super) const M_BIOMETRIC_AUTH_1: u128 = 1 << 24;
pub(super) const M_DEX_LOADER: u128 = 1 << 25;
pub(super) const M_SYSTEM_LOAD: u128 = 1 << 26;
pub(super) const M_CMD_EXEC: u128 = 1 << 27;
pub(super) const M_SECURE_RAND_SEED: u128 = 1 << 28;
pub(super) const M_IV_SPEC_INIT: u128 = 1 << 29;
pub(super) const M_STR_GET_BYTES: u128 = 1 << 30;
pub(super) const M_CLIPBOARD_GET: u128 = 1 << 31;
pub(super) const M_JS_PROMPT_CONFIRM: u128 = 1 << 32;
pub(super) const M_DEXVMP_BRIDGE: u128 = 1 << 33;
pub(super) const M_WEB_RESOURCE_RESP: u128 = 1 << 34;
pub(super) const M_URL_DECODER: u128 = 1 << 35;
pub(super) const M_STR_STARTS_WITH: u128 = 1 << 36;
pub(super) const M_URI_GET_SCHEME: u128 = 1 << 37;
pub(super) const M_URI_GET_HOST: u128 = 1 << 38;
pub(super) const M_URL_UTIL_NET: u128 = 1 << 39;
pub(super) const M_WEB_LOAD_URL: u128 = 1 << 40;
pub(super) const M_WEB_REMOVE_JS_BRIDGE: u128 = 1 << 41;
pub(super) const M_BINDER_CALLER_CHECK: u128 = 1 << 42;
pub(super) const M_STR_EQUALS: u128 = 1 << 43;
pub(super) const M_SECRET_KEY_SPEC: u128 = 1 << 44;
pub(super) const M_LOCAL_SERVER: u128 = 1 << 45;
pub(super) const M_STR_TO_CHAR_ARRAY: u128 = 1 << 46;
pub(super) const M_PLAINTEXT_STORAGE: u128 = 1 << 47;
pub(super) const M_CRYPTO_OR_ENC_STORE: u128 = 1 << 48;
pub(super) const M_CONTENT_VALUES_PUT: u128 = 1 << 49;
pub(super) const M_CURSOR_GET_STR: u128 = 1 << 50;
pub(super) const M_PATH_NORMALIZE_GUARD: u128 = 1 << 51;
pub(super) const M_WEB_EVAL_JS: u128 = 1 << 52;
pub(super) const M_EXT_INPUT_SOURCE: u128 = 1 << 53;
pub(super) const M_PATTERN_COMPILE: u128 = 1 << 54;
pub(super) const M_MATCHER_FIND: u128 = 1 << 55;
pub(super) const M_MATCHER_MATCHES: u128 = 1 << 56;
pub(super) const M_SB_TO_STRING: u128 = 1 << 57;
pub(super) const M_URI_PARSE: u128 = 1 << 58;
pub(super) const M_ROUTE_DISPATCH: u128 = 1 << 59;

pub(super) const S_DISPLAY_NAME: u32 = 1 << 0;
pub(super) const S_HOTPATCH_HOOK: u32 = 1 << 1;
pub(super) const S_URL_PREFIX_NO_SLASH: u32 = 1 << 2;
pub(super) const S_HTTP_SCHEME: u32 = 1 << 3;
pub(super) const S_NON_HTTP_SCHEME: u32 = 1 << 4;
pub(super) const S_LOCALHOST_BIND: u32 = 1 << 5;
pub(super) const S_CREDENTIAL_KEY: u32 = 1 << 6;
pub(super) const S_DOTDOT: u32 = 1 << 7;
pub(super) const S_JS_SCHEME: u32 = 1 << 8;


pub(super) const ANY_TRIGGER_MASK: u128 = M_PENDING_INTENT_GET
    | M_ZIP_ENTRY_NAME
    | M_FILE_WRITE
    | M_URI_CREATE
    | M_WEB_PERM_GRANT
    | M_WEB_MIXED_CONTENT
    | M_WEB_JS_BRIDGE
    | M_WEB_FILE_ACCESS
    | M_WEB_DEBUG
    | M_SSL_PROCEED
    | M_INTENT_PARSE_URI
    | M_CLASS_FOR_NAME
    | M_SQL_EXEC
    | M_OBJ_READ_OBJ
    | M_GET_SERIALIZABLE
    | M_XML_FACTORY
    | M_BIOMETRIC_AUTH_1
    | M_DEX_LOADER
    | M_SYSTEM_LOAD
    | M_CMD_EXEC
    | M_SECURE_RAND_SEED
    | M_IV_SPEC_INIT
    | M_SECRET_KEY_SPEC
    | M_LOCAL_SERVER
    | M_CLIPBOARD_GET
    | M_JS_PROMPT_CONFIRM
    | M_WEB_RESOURCE_RESP
    | M_FILE_INPUT_STREAM
    | M_WEB_EVAL_JS
    | M_WEB_LOAD_URL
    | M_PATTERN_COMPILE
    | M_MATCHER_FIND
    | M_URI_GET_SCHEME
    | M_URL_UTIL_NET
    | M_PLAINTEXT_STORAGE;

pub(super) struct SastTagTables {
    pub(super) method_tags: HashMap<u32, u128>,
    pub(super) xbridge_access_fields: HashMap<u32, &'static str>,
    pub(super) special_strings: HashMap<u32, u32>,
}

impl SastTagTables {
    pub(super) fn build(dex: &DexFile<'_>) -> Self {
        // 1. Pre-classify DEX method_ids table once into compact bitflags
        let mut method_tags: HashMap<u32, u128> = HashMap::new();
        for idx in 0..dex.header.method_ids_size {
            let Ok((cls, mname)) = dex.get_method_class_and_name(idx) else {
                continue;
            };
            let mut tag = match (cls.as_str(), mname.as_str()) {
                (
                    "Landroid/app/PendingIntent;",
                    "getActivity"
                    | "getActivities"
                    | "getBroadcast"
                    | "getService"
                    | "getForegroundService",
                ) => M_PENDING_INTENT_GET,
                (
                    "Landroid/content/Intent;",
                    "setComponent" | "setClass" | "setClassName" | "setPackage",
                ) => M_INTENT_EXPLICIT,
                ("Ljava/util/zip/ZipEntry;", "getName") => M_ZIP_ENTRY_NAME,
                ("Ljava/io/FileOutputStream;" | "Ljava/io/FileWriter;", "<init>")
                | ("Landroid/content/Context;", "openFileOutput")
                | ("Ljava/nio/file/Files;", "copy" | "write") => M_FILE_WRITE,
                ("Ljava/io/File;", "<init>") => M_FILE_CTOR,
                ("Ljava/io/File;", "getCanonicalPath" | "getCanonicalFile")
                | ("Ljava/nio/file/Path;", "normalize" | "toRealPath") => M_CANONICAL_PATH,
                ("Landroid/net/Uri;", "getLastPathSegment") => M_URI_LAST_SEGMENT,
                ("Ljava/net/URI;", "create" | "<init>") => M_URI_CREATE,
                ("Ljava/io/FileInputStream;", "<init>") => M_FILE_INPUT_STREAM,
                ("Landroid/webkit/PermissionRequest;", "grant") => M_WEB_PERM_GRANT,
                (
                    "Landroid/webkit/WebSettings;" | "Lcom/tencent/smtt/sdk/WebSettings;",
                    "setMixedContentMode",
                ) => M_WEB_MIXED_CONTENT,
                (
                    "Landroid/webkit/WebView;" | "Lcom/tencent/smtt/sdk/WebView;",
                    "addJavascriptInterface",
                ) => M_WEB_JS_BRIDGE,
                (
                    "Landroid/webkit/WebView;" | "Lcom/tencent/smtt/sdk/WebView;",
                    "removeJavascriptInterface",
                ) => M_WEB_REMOVE_JS_BRIDGE,
                ("Landroid/webkit/WebView;" | "Lcom/tencent/smtt/sdk/WebView;", "loadUrl") => {
                    M_WEB_LOAD_URL
                }
                (
                    "Landroid/webkit/WebView;" | "Lcom/tencent/smtt/sdk/WebView;",
                    "evaluateJavascript",
                )
                | (
                    _,
                    "evaluateJavascript"
                    | "executeJavascript"
                    | "runScript"
                    | "evalJs"
                    | "execJs"
                    | "executeJs"
                    | "injectScript"
                    | "loadJavascript",
                ) => M_WEB_EVAL_JS,
                ("Landroid/net/Uri;", "parse") => M_URI_PARSE,
                (
                    _,
                    "routeTo"
                    | "navigate"
                    | "navigation"
                    | "openUri"
                    | "openUrl"
                    | "jumpTo"
                    | "dispatchUri"
                    | "handleUri"
                    | "startRoute"
                    | "buildRoute",
                ) => M_ROUTE_DISPATCH,
                (
                    "Landroid/net/Uri;",
                    "getQueryParameter" | "getQueryParameters" | "getFragment" | "getEncodedQuery",
                )
                | (
                    "Landroid/content/Intent;",
                    "getStringExtra" | "getDataString" | "getData",
                )
                | ("Landroid/os/Bundle;", "getString")
                | ("Landroid/webkit/WebMessage;", "getData")
                | ("Lorg/json/JSONObject;", "optString" | "getString") => M_EXT_INPUT_SOURCE,
                ("Ljava/util/regex/Pattern;", "compile")
                | ("Lkotlin/text/Regex;", "<init>") => M_PATTERN_COMPILE,
                ("Ljava/util/regex/Matcher;", "find")
                | ("Lkotlin/text/Regex;", "containsMatchIn") => M_MATCHER_FIND,
                ("Ljava/util/regex/Matcher;", "matches")
                | ("Lkotlin/text/Regex;", "matches") => M_MATCHER_MATCHES,
                ("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;", "toString") => {
                    M_SB_TO_STRING
                }
                (
                    "Landroid/webkit/WebSettings;" | "Lcom/tencent/smtt/sdk/WebSettings;",
                    "setAllowUniversalAccessFromFileURLs" | "setAllowFileAccessFromFileURLs",
                ) => M_WEB_FILE_ACCESS,
                (
                    "Landroid/webkit/WebView;" | "Lcom/tencent/smtt/sdk/WebView;",
                    "setWebContentsDebuggingEnabled",
                ) => M_WEB_DEBUG,
                (
                    "Landroid/webkit/SslErrorHandler;"
                    | "Lcom/tencent/smtt/export/external/interfaces/SslErrorHandler;",
                    "proceed",
                ) => M_SSL_PROCEED,
                ("Landroid/content/Intent;", "parseUri") => M_INTENT_PARSE_URI,
                ("Ljava/lang/Class;", "forName") => M_CLASS_FOR_NAME,
                (
                    "Landroid/content/Context;"
                    | "Landroid/app/Activity;"
                    | "Landroid/content/ContextWrapper;",
                    "startActivity" | "startActivityForResult",
                ) => M_START_ACTIVITY,
                ("Landroid/database/sqlite/SQLiteDatabase;", "rawQuery")
                | ("Landroid/database/sqlite/SQLiteQueryBuilder;", "appendWhere") => M_SQL_EXEC,
                ("Landroid/database/sqlite/SQLiteDatabase;", "execSQL") => {
                    M_SQL_EXEC | M_PLAINTEXT_STORAGE
                }
                (
                    "Landroid/database/sqlite/SQLiteDatabase;",
                    "insert"
                    | "insertOrThrow"
                    | "insertWithOnConflict"
                    | "replace"
                    | "replaceOrThrow"
                    | "update",
                )
                | ("Landroid/content/SharedPreferences$Editor;", "putString") => {
                    M_PLAINTEXT_STORAGE
                }
                ("Landroid/content/ContentValues;", "put") => {
                    M_PLAINTEXT_STORAGE | M_CONTENT_VALUES_PUT
                }
                ("Landroid/content/ContentResolver;", "insert" | "openOutputStream") => {
                    M_CONTENT_VALUES_PUT
                }
                (
                    "Landroid/database/Cursor;",
                    "getString" | "getColumnIndex" | "getColumnIndexOrThrow",
                )
                | ("Landroid/content/ContentResolver;", "query") => M_CURSOR_GET_STR,
                ("Ljava/lang/String;", "contains" | "replace" | "replaceAll" | "indexOf")
                | ("Ljava/net/URI;", "normalize") => M_PATH_NORMALIZE_GUARD,
                ("Ljavax/crypto/Cipher;", "getInstance" | "doFinal")
                | ("Landroidx/security/crypto/EncryptedSharedPreferences;", "create") => {
                    M_CRYPTO_OR_ENC_STORE
                }
                ("Ljava/lang/StringBuilder;", "append")
                | ("Ljava/lang/String;", "concat" | "format") => M_STR_CONCAT,
                ("Ljava/lang/String;", "startsWith") => M_STR_STARTS_WITH,
                ("Ljava/lang/String;", "equals" | "equalsIgnoreCase") => M_STR_EQUALS,
                ("Landroid/net/Uri;" | "Ljava/net/URI;", "getScheme")
                | ("Ljava/net/URL;", "getProtocol") => M_URI_GET_SCHEME,
                ("Landroid/net/Uri;" | "Ljava/net/URI;" | "Ljava/net/URL;", "getHost") => {
                    M_URI_GET_HOST
                }
                ("Landroid/webkit/URLUtil;", "isNetworkUrl" | "isHttpUrl" | "isHttpsUrl") => {
                    M_URL_UTIL_NET
                }
                (
                    "Landroid/os/Binder;",
                    "getCallingUid" | "getCallingPid" | "getCallingUserHandle",
                )
                | (
                    "Landroid/content/Context;" | "Landroid/content/ContextWrapper;",
                    "checkCallingPermission"
                    | "checkCallingOrSelfPermission"
                    | "enforceCallingPermission"
                    | "enforceCallingOrSelfPermission"
                    | "checkPermission",
                )
                | (
                    "Landroid/content/pm/PackageManager;",
                    "getPackagesForUid" | "getNameForUid",
                )
                | (
                    "Landroid/app/AppOpsManager;",
                    "checkPackage" | "noteOp" | "noteOpNoThrow" | "checkOp" | "checkOpNoThrow",
                ) => M_BINDER_CALLER_CHECK,
                ("Ljava/io/ObjectInputStream;", "readObject") => M_OBJ_READ_OBJ,
                ("Landroid/content/Intent;", "getSerializableExtra")
                | ("Landroid/os/Bundle;", "getSerializable")
                | ("Landroid/os/Parcel;", "readValue") => M_GET_SERIALIZABLE,
                (
                    "Ljavax/xml/parsers/DocumentBuilderFactory;"
                    | "Ljavax/xml/parsers/SAXParserFactory;"
                    | "Ljavax/xml/stream/XMLInputFactory;",
                    "newInstance",
                ) => M_XML_FACTORY,
                (
                    "Ljavax/xml/parsers/DocumentBuilderFactory;"
                    | "Ljavax/xml/parsers/SAXParserFactory;"
                    | "Ljavax/xml/stream/XMLInputFactory;",
                    "setFeature" | "setProperty",
                ) => M_XML_SET_FEATURE,
                (
                    "Ldalvik/system/DexClassLoader;" | "Ldalvik/system/InMemoryDexClassLoader;",
                    "<init>",
                )
                | ("Ldalvik/system/DexFile;", "loadDex") => M_DEX_LOADER,
                ("Ljava/lang/System;" | "Ljava/lang/Runtime;", "load") => M_SYSTEM_LOAD,
                ("Ljava/lang/Runtime;", "exec") | ("Ljava/lang/ProcessBuilder;", "start") => {
                    M_CMD_EXEC
                }
                ("Ljava/security/SecureRandom;", "setSeed") => M_SECURE_RAND_SEED,
                ("Ljavax/crypto/spec/IvParameterSpec;", "<init>") => M_IV_SPEC_INIT,
                (
                    "Ljavax/crypto/spec/SecretKeySpec;"
                    | "Ljavax/crypto/spec/DESKeySpec;"
                    | "Ljavax/crypto/spec/DESedeKeySpec;"
                    | "Ljavax/crypto/spec/PBEKeySpec;",
                    "<init>",
                ) => M_SECRET_KEY_SPEC,
                ("Ljava/lang/String;", "getBytes") => M_STR_GET_BYTES,
                ("Ljava/lang/String;", "toCharArray") => M_STR_TO_CHAR_ARRAY,
                (
                    "Ljava/net/ServerSocket;"
                    | "Landroid/net/LocalServerSocket;"
                    | "Lfi/iki/elonen/NanoHTTPD;"
                    | "Lorg/nanohttpd/protocols/http/NanoHTTPD;"
                    | "Lio/netty/bootstrap/ServerBootstrap;"
                    | "Lorg/java_websocket/server/WebSocketServer;",
                    "<init>" | "bind" | "start",
                )
                | ("Ljava/nio/channels/ServerSocketChannel;", "open" | "bind") => M_LOCAL_SERVER,
                ("Landroid/content/ClipboardManager;", "getPrimaryClip" | "getText")
                | ("Landroid/content/ClipData$Item;", "getText" | "coerceToText") => {
                    M_CLIPBOARD_GET
                }
                ("Landroid/webkit/JsPromptResult;", "confirm") => M_JS_PROMPT_CONFIRM,
                (
                    "Landroid/webkit/WebResourceResponse;"
                    | "Lcom/tencent/smtt/export/external/interfaces/WebResourceResponse;"
                    | "Lcom/uc/webview/export/WebResourceResponse;",
                    "<init>",
                ) => M_WEB_RESOURCE_RESP,
                ("Ljava/net/URLDecoder;", "decode") => M_URL_DECODER,
                _ => 0,
            };

            // Check parameterized constructors/overloads only for the rare specific methods
            if cls == "Landroid/content/Intent;" && mname == "<init>" {
                if let Ok((_, params, _, _)) = dex.get_method_ref(idx)
                    && params.iter().any(|p| p == "java.lang.Class")
                {
                    tag |= M_INTENT_EXPLICIT;
                }
            } else if (cls == "Landroidx/biometric/BiometricPrompt;"
                || cls == "Landroid/hardware/biometrics/BiometricPrompt;")
                && mname == "authenticate"
                && let Ok((_, params, _, _)) = dex.get_method_ref(idx)
                && !params.iter().any(|p| p.contains("CryptoObject"))
            {
                tag |= M_BIOMETRIC_AUTH_1;
            } else if cls.starts_with("Lcom/fort/andJni/JniLib")
                || cls.starts_with("Lcom/fort/andjni/JniLib")
            {
                tag |= M_DEXVMP_BRIDGE;
            }

            if cls.starts_with("Lnet/sqlcipher/")
                || cls.starts_with("Lcom/tencent/wcdb/")
            {
                tag |= M_CRYPTO_OR_ENC_STORE;
            }
            if tag != 0 {
                method_tags.insert(idx, tag);
            }
        }

        // 1b. Pre-classify scoped JSBridge Access enum fields (`PUBLIC`/`PROTECT`/`PRIVATE`/`SECURE`)
        let mut xbridge_access_fields: HashMap<u32, &'static str> = HashMap::new();
        for fidx in 0..dex.header.field_ids_size {
            let Ok((cls, _ty, fname)) = dex.get_field_ref(fidx) else {
                continue;
            };
            let level = match fname.as_str() {
                "PUBLIC" => "PUBLIC",
                "PROTECT" => "PROTECT",
                "PRIVATE" => "PRIVATE",
                "SECURE" => "SECURE",
                _ => continue,
            };
            let cls_lower = cls.to_ascii_lowercase();
            if cls_lower.ends_with("access;")
                && (cls_lower.contains("bridge") || cls_lower.contains("method"))
            {
                xbridge_access_fields.insert(fidx, level);
            }
        }

        // 2. Pre-classify special string_ids
        let mut special_strings: HashMap<u32, u32> = HashMap::new();
        for idx in 0..dex.header.string_ids_size {
            let Ok(s) = dex.get_string(idx) else {
                continue;
            };
            let mut flags = 0u32;
            if s == "_display_name" {
                flags |= S_DISPLAY_NAME;
            }
            if s == "nativeLibraryPathElements" || s == "dynamicdeploy" {
                flags |= S_HOTPATCH_HOOK;
            }
            if is_url_prefix_without_trailing_slash(&s) {
                flags |= S_URL_PREFIX_NO_SLASH;
            }
            let lower = s.to_ascii_lowercase();
            if matches!(lower.as_str(), "http" | "https" | "http://" | "https://") {
                flags |= S_HTTP_SCHEME;
            }
            if matches!(
                lower.as_str(),
                "data" | "data:" | "javascript" | "javascript:" | "file" | "file:" | "blob"
            ) {
                flags |= S_NON_HTTP_SCHEME;
            }
            if lower.starts_with("javascript:") {
                flags |= S_JS_SCHEME;
            }
            if lower.contains("127.0.0.1")
                || lower.contains("0.0.0.0")
                || lower.contains("localhost:")
                || lower.starts_with("http://localhost")
            {
                flags |= S_LOCALHOST_BIND;
            }
            if is_sensitive_credential_storage_key(&s) {
                flags |= S_CREDENTIAL_KEY;
            }
            if s == ".." || s == "../" || s == "/.." || s == "\\.." {
                flags |= S_DOTDOT;
            }
            if flags != 0 {
                special_strings.insert(idx, flags);
            }
        }

        Self {
            method_tags,
            xbridge_access_fields,
            special_strings,
        }
    }
}
