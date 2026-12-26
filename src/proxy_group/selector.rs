use std::sync::Arc;

use parking_lot::RwLock;

use super::proxy_state::ProxyStateStore;
use super::{GroupBase, HealthCheckOpts, ProxyGroup};

/// Manual proxy selection group: the user picks which proxy to use.
pub struct SelectorGroup {
    base: GroupBase,
    current: RwLock<String>,
}

impl SelectorGroup {
    /// The first member is in use until another one is chosen, unless the
    /// group has the member `default_selected`.
    ///
    /// mihomo compat: selector.go NewSelector, selectedProxy.
    pub fn new(
        name: String,
        proxies: Vec<String>,
        default_selected: Option<&str>,
        hc: HealthCheckOpts,
        state_store: Arc<ProxyStateStore>,
    ) -> Self {
        let first = proxies.first().cloned().unwrap_or_default();
        let group = Self {
            base: GroupBase::new(name, proxies, hc, state_store),
            current: RwLock::new(first),
        };
        if let Some(name) = default_selected {
            group.select(name);
        }
        group
    }
}

impl ProxyGroup for SelectorGroup {
    fn base(&self) -> &GroupBase {
        &self.base
    }

    fn group_type(&self) -> &str {
        "Selector"
    }

    fn now(&self) -> String {
        self.current.read().clone()
    }

    fn select(&self, name: &str) -> bool {
        let is_member = self.base.contains(name);
        if is_member {
            *self.current.write() = name.to_string();
        }
        is_member
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(members: &[&str], default_selected: Option<&str>) -> SelectorGroup {
        let hc = HealthCheckOpts {
            url: String::new(),
            interval_secs: 0,
            max_failed_times: None,
            test_timeout: None,
            lazy: true,
            expected_status: None,
        };
        let members = members.iter().map(|name| name.to_string()).collect();
        let store = Arc::default();
        SelectorGroup::new("Pick".to_string(), members, default_selected, hc, store)
    }

    #[test]
    fn the_first_member_is_in_use_until_another_one_is_chosen() {
        let group = group(&["a", "b", "c"], None);
        assert_eq!(group.name(), "Pick");
        assert_eq!(group.group_type(), "Selector");
        assert_eq!(group.all(), ["a", "b", "c"]);
        assert_eq!(group.now(), "a");

        assert!(group.select("b"));
        assert_eq!(group.now(), "b");
        assert!(!group.select("nonexistent"));
        assert_eq!(group.now(), "b");
    }

    /// Regression: `default-selected` was ignored.
    #[test]
    fn the_config_can_name_the_member_to_start_with() {
        assert_eq!(group(&["a", "b"], Some("b")).now(), "b");
        // mihomo compat: selector.go selectedProxy.
        assert_eq!(group(&["a", "b"], Some("gone")).now(), "a");
        assert_eq!(group(&["a", "b"], Some("")).now(), "a");
    }

    #[test]
    fn a_group_with_nothing_in_it_uses_nothing() {
        assert_eq!(group(&[], None).now(), "");
        assert_eq!(group(&[], None).pick(None), None);
    }
}
