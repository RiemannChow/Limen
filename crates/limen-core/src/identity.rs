//! Workload identity and on-behalf-of delegation.
//!
//! `agent_id` alone is a claim, not an identity. A card carries verifiable
//! attributes and a HMAC-SHA256 signature over its canonical JSON claims.
//! A delegation is an append-only chain of cards: each card is issued by the
//! subject of the previous one and may only narrow its scopes.

use crate::{now_ms, LimenError, Result};
use ring::hmac;
use serde::{Deserialize, Serialize};

pub const DEFAULT_AUDIENCE: &str = "limen";
pub const DEFAULT_MAX_DELEGATION_DEPTH: usize = 3;
const DEVELOPMENT_SECRET: &[u8] = b"limen-development-secret";

/// Claims covered by the card signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedAgentCard {
    pub issuer: String,
    pub subject: String,
    pub audience: String,
    pub tenant: String,
    pub expires_at_ms: u64,
    pub scopes: Vec<String>,
}

/// A signed workload identity card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCard {
    #[serde(flatten)]
    pub claims: UnsignedAgentCard,
    pub signature: String,
}

/// Append-only chain. `cards[0]` is the root principal, the last card is the
/// identity actually acting on the request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Delegation {
    pub cards: Vec<AgentCard>,
}

/// The checked result of a delegation chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedIdentity {
    pub principal: String,
    pub tenant: String,
    pub scopes: Vec<String>,
    pub depth: usize,
}

/// Verifies signatures and chain invariants without any network call.
#[derive(Debug, Clone)]
pub struct IdentityAuthority {
    key: hmac::Key,
    audience: String,
    max_depth: usize,
    require_identity: bool,
}

impl IdentityAuthority {
    pub fn new(
        secret: &[u8],
        audience: impl Into<String>,
        max_depth: usize,
        require_identity: bool,
    ) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret),
            audience: audience.into(),
            max_depth: max_depth.max(1),
            require_identity,
        }
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    pub fn max_depth(&self) -> usize {
        self.max_depth
    }

    pub fn requires_identity(&self) -> bool {
        self.require_identity
    }

    /// Issue a signed card. Used by issuance services and tests.
    pub fn issue(&self, claims: UnsignedAgentCard) -> AgentCard {
        let bytes = serde_json::to_vec(&claims).unwrap_or_default();
        let signature = hmac::sign(&self.key, &bytes);
        AgentCard {
            claims,
            signature: hex(signature.as_ref()),
        }
    }

    /// Verify every card and the delegation invariants.
    pub fn verify(&self, delegation: &Delegation) -> Result<VerifiedIdentity> {
        if delegation.cards.is_empty() {
            return Err(LimenError::Denied("delegation chain is empty".to_string()));
        }
        if delegation.cards.len() > self.max_depth {
            return Err(LimenError::Denied(format!(
                "delegation depth {} exceeds limit {}",
                delegation.cards.len(),
                self.max_depth
            )));
        }

        let mut previous: Option<&AgentCard> = None;
        let tenant = &delegation.cards[0].claims.tenant;
        for (index, card) in delegation.cards.iter().enumerate() {
            let claims = &card.claims;
            let bytes = serde_json::to_vec(claims).unwrap_or_default();
            if hmac::verify(
                &self.key,
                &bytes,
                &unhex(&card.signature).unwrap_or_default(),
            )
            .is_err()
            {
                return Err(LimenError::Denied(format!(
                    "card {index} has an invalid signature"
                )));
            }
            if claims.audience != self.audience {
                return Err(LimenError::Denied(format!(
                    "card {index} audience does not match"
                )));
            }
            if u128::from(claims.expires_at_ms) <= now_ms() {
                return Err(LimenError::Denied(format!("card {index} is expired")));
            }
            if claims.issuer.is_empty() || claims.subject.is_empty() || claims.tenant.is_empty() {
                return Err(LimenError::Denied(format!("card {index} has empty claims")));
            }
            if claims.tenant != *tenant {
                return Err(LimenError::Denied("delegation crosses tenants".into()));
            }
            if let Some(prev) = previous {
                if claims.issuer != prev.claims.subject {
                    return Err(LimenError::Denied(format!(
                        "card {index} is not issued by the previous subject"
                    )));
                }
                if !claims.scopes.iter().all(|s| prev.claims.scopes.contains(s)) {
                    return Err(LimenError::Denied(format!("card {index} escalates scopes")));
                }
            }
            previous = Some(card);
        }

        let last = previous.expect("chain is not empty");
        Ok(VerifiedIdentity {
            principal: last.claims.subject.clone(),
            tenant: tenant.clone(),
            scopes: last.claims.scopes.clone(),
            depth: delegation.cards.len(),
        })
    }
}

impl Default for IdentityAuthority {
    fn default() -> Self {
        Self::new(
            DEVELOPMENT_SECRET,
            DEFAULT_AUDIENCE,
            DEFAULT_MAX_DELEGATION_DEPTH,
            false,
        )
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    (0..bytes.len())
        .step_by(2)
        .map(|i| {
            let hi = (bytes[i] as char).to_digit(16)?;
            let lo = (bytes[i + 1] as char).to_digit(16)?;
            Some((hi * 16 + lo) as u8)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card(
        authority: &IdentityAuthority,
        issuer: &str,
        subject: &str,
        scopes: &[&str],
    ) -> AgentCard {
        authority.issue(UnsignedAgentCard {
            issuer: issuer.into(),
            subject: subject.into(),
            audience: DEFAULT_AUDIENCE.into(),
            tenant: "acme".into(),
            expires_at_ms: (now_ms() + 60_000) as u64,
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
        })
    }

    #[test]
    fn signed_card_verifies() {
        let authority = IdentityAuthority::default();
        let delegation = Delegation {
            cards: vec![card(
                &authority,
                "human:alice",
                "agent:planner",
                &["tool:read"],
            )],
        };
        let verified = authority.verify(&delegation).unwrap();
        assert_eq!(verified.principal, "agent:planner");
        assert_eq!(verified.tenant, "acme");
        assert_eq!(verified.depth, 1);
    }

    #[test]
    fn signed_delegation_chain_narrows_scope() {
        let authority = IdentityAuthority::default();
        let root = card(
            &authority,
            "human:alice",
            "agent:planner",
            &["tool:read", "tool:write"],
        );
        let delegate = card(&authority, "agent:planner", "agent:worker", &["tool:read"]);
        let verified = authority
            .verify(&Delegation {
                cards: vec![root, delegate],
            })
            .unwrap();
        assert_eq!(verified.principal, "agent:worker");
        assert_eq!(verified.scopes, vec!["tool:read"]);
    }

    #[test]
    fn tampered_and_expired_cards_are_denied() {
        let authority = IdentityAuthority::default();
        let mut delegation = Delegation {
            cards: vec![card(
                &authority,
                "human:alice",
                "agent:planner",
                &["tool:read"],
            )],
        };
        delegation.cards[0].claims.scopes.push("tool:write".into());
        assert!(authority.verify(&delegation).is_err());

        let mut expired = card(&authority, "human:alice", "agent:planner", &["tool:read"]);
        expired.claims.expires_at_ms = 1;
        let resign = authority.issue(expired.claims.clone());
        expired.signature = resign.signature;
        assert!(authority
            .verify(&Delegation {
                cards: vec![expired]
            })
            .is_err());
    }

    #[test]
    fn broken_chain_and_scope_escalation_are_denied() {
        let authority = IdentityAuthority::default();
        let root = card(&authority, "human:alice", "agent:planner", &["tool:read"]);
        let stranger = card(&authority, "agent:other", "agent:worker", &["tool:read"]);
        assert!(authority
            .verify(&Delegation {
                cards: vec![root.clone(), stranger],
            })
            .is_err());

        let escalated = card(
            &authority,
            "agent:planner",
            "agent:worker",
            &["tool:read", "tool:write"],
        );
        assert!(authority
            .verify(&Delegation {
                cards: vec![root, escalated],
            })
            .is_err());
    }

    #[test]
    fn depth_limit_is_enforced() {
        let authority = IdentityAuthority::new(b"secret", DEFAULT_AUDIENCE, 2, false);
        let a = card(&authority, "human:alice", "agent:a", &["read"]);
        let b = card(&authority, "agent:a", "agent:b", &["read"]);
        let c = card(&authority, "agent:b", "agent:c", &["read"]);
        assert!(authority
            .verify(&Delegation {
                cards: vec![a, b, c]
            })
            .is_err());
    }
}
