//! Convert existing OpenAPI services into MCP tools at the gateway boundary.

use crate::registry::ToolDescriptor;
use limen_core::{LimenError, Result};
use serde_json::{json, Map, Value};

const METHODS: &[&str] = &["get", "post", "put", "patch", "delete"];

pub fn from_openapi(document: &Value) -> Result<Vec<ToolDescriptor>> {
    let paths = document
        .get("paths")
        .and_then(Value::as_object)
        .ok_or_else(|| LimenError::InvalidInput("OpenAPI document has no `paths` object".into()))?;
    let mut descriptors = Vec::new();

    for (path, path_item) in paths {
        let Some(item) = path_item.as_object() else {
            continue;
        };
        for method in METHODS {
            let Some(operation) = item.get(*method).and_then(Value::as_object) else {
                continue;
            };
            let description = operation
                .get("summary")
                .or_else(|| operation.get("description"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mut properties = Map::new();
            let mut required = Vec::new();

            if let Some(parameters) = operation.get("parameters").and_then(Value::as_array) {
                for parameter in parameters {
                    let Some(param) = parameter.as_object() else {
                        continue;
                    };
                    let Some(name) = param.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let location = param.get("in").and_then(Value::as_str).unwrap_or("query");
                    let note = param
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let raw = param
                        .get("schema")
                        .cloned()
                        .unwrap_or_else(|| json!({"type": "string"}));
                    let mut schema = resolve_refs(&raw, document, 0);
                    if let Some(object) = schema.as_object_mut() {
                        object.insert("description".into(), json!(format!("[{location}] {note}")));
                    }
                    properties.insert(name.to_string(), schema);
                    if param
                        .get("required")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        required.push(json!(name));
                    }
                }
            }

            if let Some(body) = operation
                .get("requestBody")
                .and_then(|value| value.pointer("/content/application~1json/schema"))
            {
                properties.insert("body".into(), resolve_refs(body, document, 0));
            }

            let tags = operation
                .get("tags")
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();

            descriptors.push(ToolDescriptor {
                name: tool_name(method, path),
                description,
                input_schema: json!({
                    "type": "object",
                    "properties": properties,
                    "required": required,
                }),
                tags,
                risk: Default::default(),
            });
        }
    }
    Ok(descriptors)
}

fn tool_name(method: &str, path: &str) -> String {
    let segments: Vec<String> = path
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|segment| !segment.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    if segments.is_empty() {
        method.to_string()
    } else {
        format!("{method}_{}", segments.join("_"))
    }
}

fn resolve_refs(value: &Value, root: &Value, depth: usize) -> Value {
    if depth > 8 {
        return json!({"type": "object"});
    }
    match value {
        Value::Object(map) => {
            if let Some(Value::String(reference)) = map.get("$ref") {
                if let Some(local) = reference.strip_prefix("#/") {
                    let mut resolved = root;
                    let mut found = true;
                    for segment in local.split('/') {
                        let key = segment.replace("~1", "/").replace("~0", "~");
                        match resolved.get(&key) {
                            Some(value) => resolved = value,
                            None => {
                                found = false;
                                break;
                            }
                        }
                    }
                    if found {
                        return resolve_refs(resolved, root, depth + 1);
                    }
                }
            }
            let resolved: Map<String, Value> = map
                .iter()
                .map(|(key, value)| (key.clone(), resolve_refs(value, root, depth + 1)))
                .collect();
            Value::Object(resolved)
        }
        Value::Array(values) => Value::Array(
            values
                .iter()
                .map(|value| resolve_refs(value, root, depth + 1))
                .collect(),
        ),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_paths_parameters_and_refs() {
        let document = json!({
            "openapi": "3.0.0",
            "paths": {
                "/v1/orders/{order_id}": {
                    "get": {
                        "summary": "Get an order by id",
                        "tags": ["orders"],
                        "parameters": [
                            {"name": "order_id", "in": "path", "required": true,
                             "schema": {"type": "string"}}
                        ]
                    },
                    "post": {
                        "description": "Update an order",
                        "requestBody": {"content": {"application/json": {
                            "schema": {"$ref": "#/components/schemas/OrderUpdate"}
                        }}}
                    }
                }
            },
            "components": {"schemas": {"OrderUpdate": {
                "type": "object",
                "properties": {"status": {"type": "string"}}
            }}}
        });
        let tools = from_openapi(&document).unwrap();
        assert_eq!(tools.len(), 2);
        let get = tools
            .iter()
            .find(|t| t.name == "get_v1_orders_order_id")
            .unwrap();
        assert_eq!(get.description, "Get an order by id");
        assert_eq!(get.input_schema["required"][0], "order_id");
        assert_eq!(get.tags, vec!["orders"]);
        let post = tools
            .iter()
            .find(|t| t.name == "post_v1_orders_order_id")
            .unwrap();
        assert_eq!(post.input_schema["properties"]["body"]["type"], "object");
        assert!(post.input_schema["properties"]["body"]["properties"]["status"].is_object());
    }

    #[test]
    fn example_document_converts_to_tools() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/openapi.json");
        let text = std::fs::read_to_string(path).unwrap();
        let document: Value = serde_json::from_str(&text).unwrap();
        let tools = from_openapi(&document).unwrap();
        assert_eq!(tools.len(), 3);
        assert!(tools
            .iter()
            .any(|tool| tool.name == "get_v1_orders_order_id"));
        assert!(tools.iter().any(|tool| tool.name == "get_v1_orders"));
    }

    #[test]
    fn rejects_documents_without_paths() {
        assert!(from_openapi(&json!({"openapi": "3.0.0"})).is_err());
    }
}
