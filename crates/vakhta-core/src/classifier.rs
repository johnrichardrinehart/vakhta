use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::session::SessionId;

/// Classification tags attached to a session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionClassification {
    pub group: String,
    pub facet: String,
    pub description: String,
    pub progress: f32,
    #[serde(default)]
    pub related_sessions: Vec<SessionId>,
    pub updated_at_ms: u64,
}

impl Default for SessionClassification {
    fn default() -> Self {
        Self {
            group: "ungrouped".to_string(),
            facet: "general".to_string(),
            description: String::new(),
            progress: 0.0,
            related_sessions: Vec::new(),
            updated_at_ms: 0,
        }
    }
}

/// Sticky human overrides that automated reclassification must not overwrite.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HumanOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_sessions: Option<Vec<SessionId>>,
    pub overridden_by: String,
    pub updated_at_ms: u64,
}

impl HumanOverrides {
    /// Merge newer non-empty override fields onto existing sticky overrides.
    pub fn merge_from(&mut self, incoming: Self) {
        if let Some(group) = incoming.group {
            self.group = Some(group);
        }
        if let Some(facet) = incoming.facet {
            self.facet = Some(facet);
        }
        if let Some(description) = incoming.description {
            self.description = Some(description);
        }
        if let Some(progress) = incoming.progress {
            self.progress = Some(progress.clamp(0.0, 1.0));
        }
        if let Some(related) = incoming.related_sessions {
            self.related_sessions = Some(related);
        }
        self.overridden_by = incoming.overridden_by;
        self.updated_at_ms = incoming.updated_at_ms;
    }
}

/// Training record captured whenever a human corrects an automated classification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrectionExample {
    pub session_id: SessionId,
    pub automated_before: SessionClassification,
    pub human_after: SessionClassification,
    pub context_snippet: String,
    pub timestamp_ms: u64,
}

/// Registry holding automated classifications, sticky human overrides, and corrections.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClassifierRegistry {
    #[serde(default)]
    pub classifications: BTreeMap<SessionId, SessionClassification>,
    #[serde(default)]
    pub human_overrides: BTreeMap<SessionId, HumanOverrides>,
    #[serde(default)]
    pub corrections: Vec<CorrectionExample>,
}

impl ClassifierRegistry {
    /// Apply an automated classification while preserving all sticky human overrides.
    pub fn apply_automated(
        &mut self,
        session_id: SessionId,
        mut auto: SessionClassification,
    ) -> SessionClassification {
        auto.progress = auto.progress.clamp(0.0, 1.0);
        if let Some(overrides) = self.human_overrides.get(&session_id) {
            if let Some(group) = &overrides.group {
                auto.group = group.clone();
            }
            if let Some(facet) = &overrides.facet {
                auto.facet = facet.clone();
            }
            if let Some(description) = &overrides.description {
                auto.description = description.clone();
            }
            if let Some(progress) = overrides.progress {
                auto.progress = progress.clamp(0.0, 1.0);
            }
            if let Some(related) = &overrides.related_sessions {
                auto.related_sessions = related.clone();
            }
        }
        self.classifications.insert(session_id, auto.clone());
        auto
    }

    /// Apply sticky human overrides and record a correction example.
    pub fn apply_human_override(
        &mut self,
        session_id: SessionId,
        incoming: HumanOverrides,
        context_snippet: impl Into<String>,
    ) -> SessionClassification {
        let before = self
            .classifications
            .get(&session_id)
            .cloned()
            .unwrap_or_default();
        let timestamp_ms = incoming.updated_at_ms;

        let sticky = self
            .human_overrides
            .entry(session_id.clone())
            .or_insert_with(|| HumanOverrides {
                overridden_by: incoming.overridden_by.clone(),
                updated_at_ms: timestamp_ms,
                ..HumanOverrides::default()
            });
        sticky.merge_from(incoming);

        let mut effective = before.clone();
        if let Some(group) = &sticky.group {
            effective.group = group.clone();
        }
        if let Some(facet) = &sticky.facet {
            effective.facet = facet.clone();
        }
        if let Some(description) = &sticky.description {
            effective.description = description.clone();
        }
        if let Some(progress) = sticky.progress {
            effective.progress = progress.clamp(0.0, 1.0);
        }
        if let Some(related) = &sticky.related_sessions {
            effective.related_sessions = related.clone();
        }
        effective.updated_at_ms = timestamp_ms;

        self.classifications
            .insert(session_id.clone(), effective.clone());
        self.corrections.push(CorrectionExample {
            session_id,
            automated_before: before,
            human_after: effective.clone(),
            context_snippet: context_snippet.into(),
            timestamp_ms,
        });
        effective
    }

    /// Return the effective classification for `session_id`, or default tags.
    #[must_use]
    pub fn effective(&self, session_id: &SessionId) -> SessionClassification {
        self.classifications
            .get(session_id)
            .cloned()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automated_reclassification_never_overwrites_sticky_human_overrides() {
        let mut reg = ClassifierRegistry::default();
        let sid = SessionId::new("sess-alpha");

        reg.apply_automated(
            sid.clone(),
            SessionClassification {
                group: "misc".to_string(),
                facet: "triage".to_string(),
                description: "initial guess".to_string(),
                progress: 0.2,
                related_sessions: vec![],
                updated_at_ms: 100,
            },
        );

        let after_human = reg.apply_human_override(
            sid.clone(),
            HumanOverrides {
                group: Some("control-plane".to_string()),
                facet: Some("security".to_string()),
                description: None,
                progress: None,
                related_sessions: None,
                overridden_by: "john".to_string(),
                updated_at_ms: 200,
            },
            "broker capability rules",
        );
        assert_eq!(after_human.group, "control-plane");
        assert_eq!(after_human.facet, "security");
        assert_eq!(reg.corrections.len(), 1);

        let after_reclassify = reg.apply_automated(
            sid.clone(),
            SessionClassification {
                group: "wrong-auto-group".to_string(),
                facet: "wrong-auto-facet".to_string(),
                description: "updated auto description".to_string(),
                progress: 0.75,
                related_sessions: vec![SessionId::new("sess-beta")],
                updated_at_ms: 300,
            },
        );
        assert_eq!(after_reclassify.group, "control-plane");
        assert_eq!(after_reclassify.facet, "security");
        assert_eq!(after_reclassify.description, "updated auto description");
        assert!((after_reclassify.progress - 0.75).abs() < f32::EPSILON);
        assert_eq!(
            after_reclassify.related_sessions,
            vec![SessionId::new("sess-beta")]
        );
    }
}
