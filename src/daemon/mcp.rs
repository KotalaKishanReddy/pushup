use std::path::Path;

use super::auth::{b64_decode, b64_encode};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use http_body_util::BodyExt as _;

use crate::daemon::api::validate_request_scope;
use crate::fuzzer::ReplayClient;
use crate::storage::StorageEngine;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

/// Runs a stdio JSON-RPC 2.0 Model Context Protocol (MCP) server backed by `data_dir`.
///
/// `allow_private_targets` / `allow_out_of_scope` are server-side operator
/// flags only — never per-call arguments, so a prompt-injected model cannot
/// widen the replay policy itself.
pub async fn run_mcp_stdio(
    data_dir: &Path,
    allow_active: bool,
    insecure: bool,
    allow_private_targets: bool,
    allow_out_of_scope: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Existing DB: genuine read-only open. Fresh dir: initialize it so a
    // standalone MCP server still works against a brand-new data dir.
    let storage = if data_dir.join("pushup.db").exists() {
        StorageEngine::open_readonly(data_dir)?
    } else {
        StorageEngine::open_without_recovery(data_dir)?
    };
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin);

    const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;
    loop {
        // Bounded line read: accumulate at most MAX_MCP_LINE_BYTES per
        // message; oversized lines are discarded to their newline and
        // answered with a parse error instead of growing memory.
        let mut buf: Vec<u8> = Vec::new();
        let mut too_large = false;
        let mut eof = false;
        loop {
            let avail = reader.fill_buf().await?;
            if avail.is_empty() {
                eof = true;
                break;
            }
            let nl_pos = avail.iter().position(|b| *b == b'\n');
            let take_len = nl_pos.map(|p| p + 1).unwrap_or(avail.len());
            if !too_large {
                if buf.len() + take_len > MAX_MCP_LINE_BYTES {
                    too_large = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(&avail[..take_len]);
                }
            }
            reader.consume(take_len);
            if nl_pos.is_some() {
                break;
            }
        }
        if eof && buf.is_empty() && !too_large {
            break;
        }
        if too_large {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("message too large (max {MAX_MCP_LINE_BYTES} bytes)") }
            });
            write_json_line(&mut stdout, &err_resp).await?;
            if eof {
                break;
            }
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if eof {
                break;
            }
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                write_json_line(&mut stdout, &err_resp).await?;
                continue;
            }
        };

        let Some(id) = req.id else {
            // Notifications (e.g. notifications/initialized) do not receive a JSON-RPC response.
            continue;
        };

        let response = match req.method.as_str() {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "pushup",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions(allow_active) }
            }),
            "tools/call" => {
                let name = req
                    .params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let result = handle_tool_call(
                    &storage,
                    data_dir,
                    allow_active,
                    insecure,
                    allow_private_targets,
                    allow_out_of_scope,
                    name,
                    &args,
                )
                .await;
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result
                })
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {other}") }
            }),
        };

        write_json_line(&mut stdout, &response).await?;
    }

    Ok(())
}

async fn write_json_line(
    stdout: &mut tokio::io::Stdout,
    val: &Value,
) -> Result<(), std::io::Error> {
    let mut encoded = serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string());
    encoded.push('\n');
    stdout.write_all(encoded.as_bytes()).await?;
    stdout.flush().await
}

fn tool_definitions(allow_active: bool) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "history_search",
            "description": "Search captured HTTP/HTTPS traffic history (newest-first).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": { "type": "string", "description": "Optional exact or substring host filter" },
                    "method": { "type": "string", "description": "Optional HTTP method filter" },
                    "status": { "type": "integer", "description": "Optional HTTP status code filter" },
                    "limit": { "type": "integer", "description": "Max rows to return (default 50, max 200)" }
                }
            }
        }),
        json!({
            "name": "history_get",
            "description": "Fetch full metadata and capped request/response bodies for a captured request ID.",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "integer", "description": "Request row ID" },
                    "max_bytes": { "type": "integer", "description": "Max bytes per body to decode (default 65536)" }
                }
            }
        }),
        json!({
            "name": "cas_stats",
            "description": "Return storage statistics (captured requests, fuzz runs, SQLite DB size).",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
    ];

    if allow_active {
        tools.push(json!({
            "name": "replay_send",
            "description": "Send a raw HTTP request to a target URL (requires --allow-active and enforces outbound IP policy).",
            "inputSchema": {
                "type": "object",
                "required": ["target_url", "raw_request_b64"],
                "properties": {
                    "target_url": { "type": "string", "description": "Destination base URL (http:// or https://)" },
                    "raw_request_b64": { "type": "string", "description": "Base64-encoded raw HTTP request bytes" }
                }
            }
        }));
    }

    tools
}

fn tool_ok(payload: Value) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
        }],
        "isError": false
    })
}

fn tool_err(msg: impl Into<String>) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": msg.into()
        }],
        "isError": true
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_tool_call(
    storage: &StorageEngine,
    data_dir: &Path,
    allow_active: bool,
    insecure: bool,
    allow_private_targets: bool,
    allow_out_of_scope: bool,
    name: &str,
    args: &Value,
) -> Value {
    match name {
        "history_search" => {
            let host = args
                .get("host")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let method = args
                .get("method")
                .and_then(|v| v.as_str())
                .map(|s| s.to_ascii_uppercase());
            let status = args.get("status").and_then(|v| v.as_i64());
            let limit = args
                .get("limit")
                .and_then(|v| v.as_i64())
                .unwrap_or(50)
                .clamp(1, 200);

            let host_escaped: Option<String> = host.as_ref().map(|h| {
                let mut out = String::with_capacity(h.len());
                for ch in h.chars() {
                    if matches!(ch, '\\' | '%' | '_') {
                        out.push('\\');
                    }
                    out.push(ch);
                }
                out
            });
            let res = storage.with_reader(0, |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, ts_ms, protocol, host, method, path, status, latency_ms, capture_state, error_text
                     FROM requests
                     WHERE (?1 IS NULL OR host LIKE '%' || ?1 || '%' ESCAPE '\\')
                       AND (?2 IS NULL OR method = ?2)
                       AND (?3 IS NULL OR status = ?3)
                     ORDER BY id DESC
                     LIMIT ?4",
                )?;
                let rows = stmt
                    .query_map(rusqlite::params![host_escaped, method, status, limit], |r| {
                        Ok(json!({
                            "id": r.get::<_, i64>(0)?,
                            "ts_ms": r.get::<_, i64>(1)?,
                            "protocol": r.get::<_, String>(2)?,
                            "host": r.get::<_, String>(3)?,
                            "method": r.get::<_, String>(4)?,
                            "path": r.get::<_, String>(5)?,
                            "status": r.get::<_, Option<i64>>(6)?,
                            "latency_ms": r.get::<_, Option<i64>>(7)?,
                            "capture_state": r.get::<_, String>(8)?,
                            "error_text": r.get::<_, Option<String>>(9)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            });

            match res {
                Ok(rows) => tool_ok(json!({ "items": rows })),
                Err(e) => tool_err(format!("history_search failed: {e}")),
            }
        }
        "history_get" => {
            let Some(id) = args.get("id").and_then(|v| v.as_i64()) else {
                return tool_err("missing required integer parameter 'id'");
            };
            let max_bytes = args
                .get("max_bytes")
                .and_then(|v| v.as_u64())
                .unwrap_or(65_536)
                .clamp(1024, 1_048_576) as usize;

            let row_res = storage.with_reader(0, |conn| {
                conn.query_row(
                    "SELECT id, ts_ms, protocol, host, method, path, status, latency_ms, capture_state, error_text, req_blob_hash, resp_blob_hash
                     FROM requests WHERE id = ?1",
                    [id],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, Option<i64>>(6)?,
                            r.get::<_, Option<i64>>(7)?,
                            r.get::<_, String>(8)?,
                            r.get::<_, Option<String>>(9)?,
                            r.get::<_, Option<String>>(10)?,
                            r.get::<_, Option<String>>(11)?,
                        ))
                    },
                )
            });

            match row_res {
                Ok((
                    id,
                    ts_ms,
                    protocol,
                    host,
                    method,
                    path,
                    status,
                    latency_ms,
                    capture_state,
                    error_text,
                    req_hash,
                    resp_hash,
                )) => {
                    let cas = storage.cas().clone();
                    let req_hash_c = req_hash.clone();
                    let resp_hash_c = resp_hash.clone();
                    let (req_preview, resp_preview) = tokio::task::spawn_blocking(move || {
                        let req = req_hash_c
                            .as_deref()
                            .and_then(|h| cas.read_bytes_capped(h, max_bytes).ok())
                            .map(|b| String::from_utf8_lossy(&b).into_owned());
                        let resp = resp_hash_c
                            .as_deref()
                            .and_then(|h| cas.read_bytes_capped(h, max_bytes).ok())
                            .map(|b| String::from_utf8_lossy(&b).into_owned());
                        (req, resp)
                    })
                    .await
                    .unwrap_or((None, None));
                    tool_ok(json!({
                        "id": id,
                        "ts_ms": ts_ms,
                        "protocol": protocol,
                        "host": host,
                        "method": method,
                        "path": path,
                        "status": status,
                        "latency_ms": latency_ms,
                        "capture_state": capture_state,
                        "error_text": error_text,
                        "req_blob_hash": req_hash,
                        "resp_blob_hash": resp_hash,
                        "request_preview": req_preview,
                        "response_preview": resp_preview,
                    }))
                }
                Err(rusqlite::Error::QueryReturnedNoRows) => {
                    tool_err(format!("request {id} not found"))
                }
                Err(e) => tool_err(format!("history_get failed: {e}")),
            }
        }
        "cas_stats" => {
            let db_path = data_dir.join("pushup.db");
            let db_size_bytes = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
            let counts = storage.with_reader(0, |conn| {
                let requests: i64 =
                    conn.query_row("SELECT COUNT(*) FROM requests", [], |r| r.get(0))?;
                let fuzz_runs: i64 =
                    conn.query_row("SELECT COUNT(*) FROM fuzz_runs", [], |r| r.get(0))?;
                let blobs: i64 = conn.query_row("SELECT COUNT(*) FROM blobs", [], |r| r.get(0))?;
                Ok((requests, fuzz_runs, blobs))
            });
            match counts {
                Ok((requests, fuzz_runs, blobs)) => tool_ok(json!({
                    "data_dir": data_dir.display().to_string(),
                    "db_size_bytes": db_size_bytes,
                    "requests": requests,
                    "fuzz_runs": fuzz_runs,
                    "blobs": blobs,
                })),
                Err(e) => tool_err(format!("cas_stats failed: {e}")),
            }
        }
        "replay_send" => {
            if !allow_active {
                return tool_err("replay_send is disabled (start MCP server with --allow-active)");
            }
            let Some(target_url) = args.get("target_url").and_then(|v| v.as_str()) else {
                return tool_err("missing required string parameter 'target_url'");
            };
            let Some(raw_b64) = args.get("raw_request_b64").and_then(|v| v.as_str()) else {
                return tool_err("missing required string parameter 'raw_request_b64'");
            };
            let Ok(raw_bytes) = b64_decode(raw_b64) else {
                return tool_err("invalid base64 in 'raw_request_b64'");
            };
            if !allow_out_of_scope {
                let rules = match storage.load_scope_rules() {
                    Ok(r) => r,
                    Err(e) => return tool_err(format!("failed to load scope rules: {e}")),
                };
                if let Err(resp) = validate_request_scope(&rules, target_url, &raw_bytes) {
                    let bytes = resp.into_body().collect().await.unwrap_or_default();
                    let text = String::from_utf8_lossy(&bytes.to_bytes()).into_owned();
                    return tool_err(text);
                }
            }
            // Private/loopback targets only when the operator launched the
            // MCP server with --allow-private-targets (server-side flag).
            let client = ReplayClient::new_with_policy(insecure, allow_private_targets);
            match client.send_raw(target_url, &raw_bytes).await {
                Ok(resp) => tool_ok(json!({
                    "status": resp.status,
                    "latency_ms": resp.latency_ms,
                    "headers": resp.headers,
                    "body_b64": b64_encode(&resp.body),
                    "body_preview": String::from_utf8_lossy(&resp.body).into_owned(),
                })),
                Err(e) => tool_err(format!("replay_send failed: {e}")),
            }
        }
        other => tool_err(format!("unknown tool: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::ScopeRule;

    #[tokio::test]
    async fn mcp_replay_send_enforces_scope() {
        let dir = tempfile::tempdir().unwrap();
        let storage = StorageEngine::open_without_recovery(dir.path()).unwrap();
        storage
            .ingest()
            .replace_scope_rules(vec![
                ScopeRule {
                    id: 1,
                    pattern: "127.0.0.1".to_owned(),
                    is_regex: false,
                    include: true,
                    enabled: true,
                },
                ScopeRule {
                    id: 2,
                    pattern: "/admin?debug=1".to_owned(),
                    is_regex: false,
                    include: false,
                    enabled: true,
                },
            ])
            .await
            .unwrap();

        let raw = b64_encode(
            b"GET http://127.0.0.1:59999/admin?debug=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        let result = handle_tool_call(
            &storage,
            dir.path(),
            true,
            false,
            false,
            false,
            "replay_send",
            &json!({
                "target_url": "http://127.0.0.1:59999/admin?debug=1",
                "raw_request_b64": raw,
            }),
        )
        .await;
        assert_eq!(result["isError"], true, "result: {result}");
        let text = result["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            text.contains("Scope"),
            "out-of-scope MCP replay must be blocked by Scope, got: {text}"
        );
        storage.shutdown().await.unwrap();
    }
}
