#![forbid(unsafe_code)]

//! Metadata-only Model Context Protocol (MCP) JSON-RPC 2.0 stdio server (`nyx mcp`).
//!
//! AI agents can discover vault structure, item names, field names, health reports, and
//! activity logs — while raw secret values NEVER cross the MCP boundary.

use crate::proto::DaemonRequest;
use anyhow::Result;
use serde_json::{Value, json};
use std::path::Path;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub async fn run_mcp_stdio(data_dir: &Path) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin);
    let mut line = String::new();

    while reader.read_line(&mut line).await? > 0 {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            line.clear();
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                line.clear();
                continue;
            }
        };
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        let reply = match method {
            "initialize" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": { "name": "nyx-mcp", "version": env!("CARGO_PKG_VERSION") },
                    "capabilities": { "tools": {} }
                }
            })),
            "notifications/initialized" => None,
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [
                        {
                            "name": "nyx_status",
                            "description": "Check Nyx daemon lock state and metadata (never exposes secrets).",
                            "inputSchema": { "type": "object", "properties": {} }
                        },
                        {
                            "name": "nyx_list_vaults",
                            "description": "List vault names, IDs, item counts, and epoch metadata.",
                            "inputSchema": { "type": "object", "properties": {} }
                        },
                        {
                            "name": "nyx_list_items",
                            "description": "List item titles, kinds, tags, and field names (metadata only — never returns secret values).",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "vault": { "type": "string" },
                                    "query": { "type": "string" }
                                }
                            }
                        },
                        {
                            "name": "nyx_health_summary",
                            "description": "Return offline password health findings (weak, reused, expiring, missing 2FA) without secret values.",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "vault": { "type": "string" } }
                            }
                        },
                        {
                            "name": "nyx_activity",
                            "description": "List recent encrypted audit log events (secret resolves & brokered HTTP requests).",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "limit": { "type": "integer", "default": 20 } }
                            }
                        }
                    ]
                }
            })),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                let daemon_req = match name {
                    "nyx_status" => Some(DaemonRequest::Status),
                    "nyx_list_vaults" => Some(DaemonRequest::VaultList),
                    "nyx_list_items" => Some(DaemonRequest::ItemList {
                        vault: args.get("vault").and_then(Value::as_str).map(str::to_string),
                        query: args.get("query").and_then(Value::as_str).map(str::to_string),
                        deleted: false,
                    }),
                    "nyx_health_summary" => Some(DaemonRequest::Health {
                        vault: args.get("vault").and_then(Value::as_str).map(str::to_string),
                    }),
                    "nyx_activity" => Some(DaemonRequest::Activity {
                        limit: args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize,
                    }),
                    _ => None,
                };
                let content_text = match daemon_req {
                    Some(dr) => match crate::send_daemon_request(data_dir, &dr, true).await {
                        Ok(resp) => serde_json::to_string_pretty(&resp)?,
                        Err(e) => json!({ "error": e.to_string() }).to_string(),
                    },
                    None => json!({ "error": format!("unknown tool: {name}") }).to_string(),
                };
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": content_text }]
                    }
                }))
            }
            _ => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            })),
        };

        if let Some(msg) = reply {
            let mut s = serde_json::to_string(&msg)?;
            s.push('\n');
            stdout.write_all(s.as_bytes()).await?;
            stdout.flush().await?;
        }
        line.clear();
    }
    Ok(())
}
