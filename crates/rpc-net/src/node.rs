//! Explicit node identities. A binding is configuration, never inferred from a label or endpoint.
use crate::serve::NamedOutbound;
use std::collections::{HashMap, HashSet};

pub const PREFIX: &str = "node:";
const MAX_BINDINGS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NodeId(Box<str>);

impl NodeId {
    pub fn parse(value: &str) -> Result<Self, String> {
        if value.is_empty()
            || value.len() > 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(
                "node ID must contain 1–64 ASCII letters, digits, dots, underscores or hyphens"
                    .into(),
            );
        }
        Ok(Self(value.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::borrow::Borrow<str> for NodeId {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

#[derive(Clone, Debug, Default)]
pub struct NodeBindings {
    bindings: HashMap<NodeId, String>,
}

impl NodeBindings {
    pub fn compile(bindings: &[(String, String)]) -> Result<Self, String> {
        if bindings.len() > MAX_BINDINGS {
            return Err(format!("at most {MAX_BINDINGS} node IDs are supported"));
        }
        let mut result = Self::default();
        let mut targets = HashSet::new();
        for (id, name) in bindings {
            let id = NodeId::parse(id)?;
            if name.is_empty()
                || name.starts_with(PREFIX)
                || matches!(
                    name.to_ascii_uppercase().as_str(),
                    "DIRECT" | "REJECT" | "PASS"
                )
            {
                return Err(
                    "node-id must bind a concrete node, not an action or another ID".into(),
                );
            }
            if result.bindings.insert(id.clone(), name.clone()).is_some() {
                return Err(format!("node ID {:?} defined twice", id.as_str()));
            }
            if !targets.insert(name) {
                return Err(format!("node {name:?} has more than one explicit identity"));
            }
        }
        Ok(result)
    }

    pub fn target(&self, id: &str) -> Option<&str> {
        self.bindings.get(id).map(String::as_str)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&NodeId, &str)> {
        self.bindings.iter().map(|(id, name)| (id, name.as_str()))
    }

    pub fn resolve<'a>(
        &self,
        id: &str,
        nodes: &'a HashMap<String, NamedOutbound>,
    ) -> Result<(&'a str, &'a NamedOutbound), String> {
        let name = self
            .target(id)
            .ok_or_else(|| format!("node ID {id:?} is not declared"))?;
        nodes
            .get_key_value(name)
            .map(|(name, node)| (name.as_str(), node))
            .ok_or_else(|| format!("node ID {id:?} is unavailable"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socks5_client::Socks5Client;

    fn node() -> NamedOutbound {
        NamedOutbound::Socks5(Socks5Client::parse_link("socks5://127.0.0.1:1080").unwrap())
    }

    #[test]
    fn rename_requires_an_explicit_binding_change_and_preserves_identity() {
        let original = NodeBindings::compile(&[("dedicated".into(), "old-label".into())]).unwrap();
        let renamed = HashMap::from([("new-label".into(), node())]);
        assert!(original.resolve("dedicated", &renamed).is_err());
        let changed = NodeBindings::compile(&[("dedicated".into(), "new-label".into())]).unwrap();
        assert_eq!(
            changed.resolve("dedicated", &renamed).unwrap().0,
            "new-label"
        );
        assert_eq!(
            original.iter().next().unwrap().0,
            changed.iter().next().unwrap().0
        );
    }

    #[test]
    fn removal_never_rebinds_to_another_node() {
        let bindings = NodeBindings::compile(&[("dedicated".into(), "edge".into())]).unwrap();
        let mut nodes = HashMap::from([("edge".into(), node()), ("backup".into(), node())]);
        assert!(bindings.resolve("dedicated", &nodes).is_ok());
        nodes.remove("edge");
        assert!(bindings.resolve("dedicated", &nodes).is_err());
        assert!(bindings.resolve("unknown", &nodes).is_err());
    }

    #[test]
    fn rejects_ambiguous_and_non_node_bindings() {
        for bindings in [
            vec![("x".into(), "edge".into()), ("x".into(), "other".into())],
            vec![("x".into(), "edge".into()), ("y".into(), "edge".into())],
            vec![("x".into(), "DIRECT".into())],
            vec![("x".into(), "node:y".into())],
            vec![("bad:id".into(), "edge".into())],
        ] {
            assert!(NodeBindings::compile(&bindings).is_err());
        }
    }
}
