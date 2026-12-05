//! Tool registry and the two meta-tools exposed to agents.

use crate::retrieval::{HybridIndex, Match};
use limen_core::{LimenError, LimenModule, Result, RiskTier};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDescriptor {
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub input_schema: Value,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub risk: RiskTier,
}

impl ToolDescriptor {
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            input_schema: json!({"type": "object", "properties": {}}),
            tags: Vec::new(),
            risk: RiskTier::Low,
        }
    }

    /// Compact form returned by `tool_search`: the model sees the name, a short
    /// description and argument names, not the full schema of every tool.
    pub fn compact(&self) -> Value {
        let properties = self
            .input_schema
            .get("properties")
            .and_then(Value::as_object)
            .map(|map| map.keys().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        json!({
            "name": self.name,
            "description": self.description,
            "arguments": properties,
            "risk": self.risk.as_str(),
        })
    }

    fn searchable_text(&self) -> String {
        format!("{} {} {}", self.name, self.description, self.tags.join(" "))
    }
}

pub trait ToolExecutor: Send + Sync {
    fn execute(&self, name: &str, arguments: &Value) -> Result<Value>;
}

/// Default executor used for dry runs and tests: echoes the invocation.
pub struct EchoExecutor;

impl ToolExecutor for EchoExecutor {
    fn execute(&self, name: &str, arguments: &Value) -> Result<Value> {
        Ok(json!({"tool": name, "arguments": arguments, "echo": true}))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub tool: ToolDescriptor,
    pub score: f64,
    pub bm25: f64,
    pub cosine: f64,
}

pub struct ToolRegistry {
    tools: RwLock<Vec<ToolDescriptor>>,
    index: RwLock<HybridIndex>,
    executors: RwLock<HashMap<String, Arc<dyn ToolExecutor>>>,
}

impl LimenModule for ToolRegistry {
    fn name(&self) -> &'static str {
        "limen-mcp"
    }
}

impl Default for ToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self {
            tools: RwLock::new(Vec::new()),
            index: RwLock::new(HybridIndex::build(&[])),
            executors: RwLock::new(HashMap::new()),
        }
    }

    fn rebuild_index(&self) {
        let items: Vec<(String, String)> = match self.tools.read() {
            Ok(tools) => tools
                .iter()
                .map(|tool| (tool.name.clone(), tool.searchable_text()))
                .collect(),
            Err(_) => return,
        };
        if let Ok(mut index) = self.index.write() {
            *index = HybridIndex::build(&items);
        }
    }

    pub fn register(&self, tool: ToolDescriptor) -> Result<()> {
        let mut tools = self
            .tools
            .write()
            .map_err(|_| LimenError::Storage("tool registry lock poisoned".into()))?;
        tools.retain(|existing| existing.name != tool.name);
        tools.push(tool);
        drop(tools);
        self.rebuild_index();
        Ok(())
    }

    /// Batch registration rebuilds the retrieval index once.
    pub fn register_many(&self, incoming: Vec<ToolDescriptor>) -> Result<()> {
        let mut tools = self
            .tools
            .write()
            .map_err(|_| LimenError::Storage("tool registry lock poisoned".into()))?;
        let mut by_name: std::collections::BTreeMap<String, ToolDescriptor> = tools
            .drain(..)
            .map(|tool| (tool.name.clone(), tool))
            .collect();
        for tool in incoming {
            by_name.insert(tool.name.clone(), tool);
        }
        *tools = by_name.into_values().collect();
        drop(tools);
        self.rebuild_index();
        Ok(())
    }

    pub fn register_executor(&self, name: &str, executor: Arc<dyn ToolExecutor>) {
        if let Ok(mut executors) = self.executors.write() {
            executors.insert(name.to_string(), executor);
        }
    }

    pub fn register_with_executor(
        &self,
        tool: ToolDescriptor,
        executor: Arc<dyn ToolExecutor>,
    ) -> Result<()> {
        self.register(tool.clone())?;
        self.register_executor(&tool.name, executor);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.tools.read().map(|t| t.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, name: &str) -> Option<ToolDescriptor> {
        self.tools
            .read()
            .ok()
            .and_then(|tools| tools.iter().find(|tool| tool.name == name).cloned())
    }

    pub fn all(&self) -> Vec<ToolDescriptor> {
        self.tools.read().map(|t| t.clone()).unwrap_or_default()
    }

    /// The semantic adapter: natural language intent in, top-k compact tool
    /// descriptors out.
    pub fn search(&self, intent: &str, top_k: usize) -> Vec<SearchHit> {
        let matches: Vec<Match> = match self.index.read() {
            Ok(index) => index.search(intent, top_k.max(1)),
            Err(_) => Vec::new(),
        };
        let tools = match self.tools.read() {
            Ok(tools) => tools,
            Err(_) => return Vec::new(),
        };
        matches
            .into_iter()
            .filter_map(|m| {
                tools
                    .iter()
                    .find(|tool| tool.name == m.name)
                    .map(|tool| SearchHit {
                        tool: tool.clone(),
                        score: m.rrf,
                        bm25: m.bm25,
                        cosine: m.cosine,
                    })
            })
            .collect()
    }

    /// Compact JSON array returned to the model by `tool_search`.
    pub fn compact_search(&self, intent: &str, top_k: usize) -> Value {
        Value::Array(
            self.search(intent, top_k)
                .into_iter()
                .map(|hit| hit.tool.compact())
                .collect(),
        )
    }

    pub fn execute(&self, name: &str, arguments: &Value) -> Result<Value> {
        let executor = self
            .executors
            .read()
            .map_err(|_| LimenError::Storage("executor registry lock poisoned".into()))?
            .get(name)
            .cloned();
        match executor {
            Some(executor) => executor.execute(name, arguments),
            None if self.get(name).is_some() => Err(LimenError::InvalidInput(format!(
                "tool `{name}` has no executor registered"
            ))),
            None => Err(LimenError::NotFound(format!("unknown tool `{name}`"))),
        }
    }

    /// Register the built-in meta-tools the gateway needs to expose an MCP-like
    /// surface with only `tool_search` + `execute_tool` in the model context.
    pub fn register_meta_tools(&self) -> Result<()> {
        let mut search = ToolDescriptor::new(
            "tool_search",
            "Find the most relevant tools for a natural-language intent. Returns compact tool descriptors.",
        );
        search.input_schema = json!({
            "type": "object",
            "properties": {"intent": {"type": "string"}, "top_k": {"type": "integer"}},
            "required": ["intent"]
        });
        search.tags = vec!["meta".into(), "discovery".into()];
        self.register(search)?;

        let mut execute = ToolDescriptor::new(
            "execute_tool",
            "Execute a discovered tool by name with JSON arguments.",
        );
        execute.input_schema = json!({
            "type": "object",
            "properties": {"name": {"type": "string"}, "arguments": {"type": "object"}},
            "required": ["name"]
        });
        execute.tags = vec!["meta".into(), "invoke".into()];
        self.register(execute)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(name: &str, description: &str) -> ToolDescriptor {
        ToolDescriptor::new(name, description)
    }

    #[test]
    fn top_k_search_returns_compact_tools() {
        let registry = ToolRegistry::new();
        registry
            .register(tool(
                "search_web",
                "search the web online for information and facts",
            ))
            .unwrap();
        registry
            .register(tool("send_email", "send an email message"))
            .unwrap();
        registry
            .register(tool("book_flight", "book an airline flight"))
            .unwrap();
        let hits = registry.search("find information online", 2);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].tool.name, "search_web");
        let compact = registry.compact_search("find information online", 1);
        assert_eq!(compact[0]["name"], "search_web");
        assert!(compact[0]["arguments"].is_array());
    }

    #[test]
    fn executor_dispatch_and_errors() {
        let registry = ToolRegistry::new();
        let descriptor = tool("echo", "echo arguments");
        registry
            .register_with_executor(descriptor, Arc::new(EchoExecutor))
            .unwrap();
        let result = registry.execute("echo", &json!({"x": 1})).unwrap();
        assert_eq!(result["tool"], "echo");
        assert!(registry.execute("missing", &json!({})).is_err());
    }

    #[test]
    fn scales_to_thousands_of_tools() {
        let registry = ToolRegistry::new();
        let tools: Vec<ToolDescriptor> = (0..3000)
            .map(|index| {
                let family = if index % 3 == 0 { "weather" } else { "billing" };
                tool(
                    &format!("tool_{index}"),
                    &format!("{family} operation number {index} for customers"),
                )
            })
            .collect();
        registry.register_many(tools).unwrap();
        assert_eq!(registry.len(), 3000);
        let hits = registry.search("billing operation for customers", 15);
        assert_eq!(hits.len(), 15);
    }
}
