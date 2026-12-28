//! The routes the feed covers: the models a session reviews through NEAR's gateway, a reviewed
//! list kept as data (`profiles/routes.json`), not every model the gateway seals.

use std::sync::LazyLock;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Routes {
    models: Vec<String>,
}

static ROUTES: LazyLock<Routes> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../profiles/routes.json"))
        .expect("profiles/routes.json holds the feed's routes")
});

/// The models the feed covers, in the list's order.
pub fn models() -> &'static [String] {
    &ROUTES.models
}

pub fn listed(model: &str) -> bool {
    ROUTES.models.iter().any(|m| m == model)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn the_list_names_each_model_once_as_the_gateway_takes_it() {
        assert!(listed("z-ai/glm-5.3-flash"));
        let unique: BTreeSet<&String> = models().iter().collect();
        assert_eq!(unique.len(), models().len());
        assert!(
            models()
                .iter()
                .all(|m| crate::gateway::url(m, "00").is_ok())
        );
    }
}
