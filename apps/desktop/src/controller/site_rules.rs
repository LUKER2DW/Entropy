//! Settings → Browser extension → Site rules: what the extension doesn't do on particular sites
//! (`vault_browser::rules`), kept in this device's state. The extension's window changes the
//! rule of the site in front through `site_rule` (`browser.rs`).

use std::rc::Rc;

use slint::{ModelRc, SharedString, VecModel};
use vault_browser::rules;
use vault_platform::device::SiteRule;

use super::{Controller, error, notice};
use crate::ui::SiteRuleRow;

impl Controller {
    /// The rules as Settings lists them, by site.
    pub(super) fn show_site_rules(&self) {
        let rows: Vec<SiteRuleRow> = self
            .state
            .borrow()
            .settings
            .site_rules
            .iter()
            .map(|rule| SiteRuleRow {
                site: SharedString::from(rule.host.as_str()),
                never_save: rule.never_save,
                no_card: rule.no_card,
                never_fill: rule.never_fill,
                no_passkeys: rule.no_passkeys,
                card_frames: SharedString::from(rule.card_frames.join(", ")),
            })
            .collect();
        self.app()
            .set_site_rules(ModelRc::from(Rc::new(VecModel::from(rows))));
    }

    /// Persist only the site rules. A browser message must never commit unrelated
    /// edits in a settings dialog or claim success when storage rejected a write.
    pub(super) fn save_site_rules(&self, rules: Vec<SiteRule>) -> bool {
        let result = vault_platform::DeviceState::load().and_then(|mut state| {
            state.settings.site_rules.clone_from(&rules);
            state.save()
        });
        if let Err(err) = result {
            self.show_site_rules();
            self.set_error(error::FILE, &err.to_string());
            return false;
        }
        self.state.borrow_mut().settings.site_rules = rules;
        self.show_site_rules();
        true
    }

    /// One setting at a time. A rule with nothing left on stays visible until removed.
    pub(super) fn site_rule_toggled(&self, site: &str, which: i32, on: bool) {
        let mut rules = self.state.borrow().settings.site_rules.clone();
        let Some(rule) = rules.iter_mut().find(|rule| rule.host == site) else {
            return;
        };
        match which {
            0 => rule.never_save = on,
            1 => rule.no_card = on,
            2 => rule.never_fill = on,
            3 => rule.no_passkeys = on,
            4 => rule.card_frames.clear(),
            _ => return,
        }
        if self.save_site_rules(rules) {
            self.notify(notice::SITE_RULE_CHANGED, site);
        }
    }

    pub(super) fn site_rule_removed(&self, site: &str) {
        let mut rules = self.state.borrow().settings.site_rules.clone();
        rules.retain(|rule| rule.host != site);
        if self.save_site_rules(rules) {
            self.notify(notice::SETTINGS_SAVED, "");
        }
    }

    /// "Add a site": a rule with every switch off, for the person to choose in.
    pub(super) fn site_rule_added(&self, typed: &str) {
        let Some(site) = rules::site_key(typed) else {
            self.set_error(error::SITE_RULE_ADDRESS, "");
            return;
        };
        let mut kept = self.state.borrow().settings.site_rules.clone();
        if kept.len() >= rules::MAX_RULES {
            self.set_error(error::SITE_RULE_ADDRESS, "");
            return;
        }
        if !kept.iter().any(|rule| rule.host == site) {
            kept.push(SiteRule {
                host: site.clone(),
                ..SiteRule::default()
            });
            kept.sort_by(|a, b| a.host.cmp(&b.host));
        }
        if !self.save_site_rules(kept) {
            return;
        }
        self.app().set_site_rule_new(SharedString::new());
        self.set_error(error::NONE, "");
        self.notify(notice::SITE_RULE_ADDED, &site);
    }
}
