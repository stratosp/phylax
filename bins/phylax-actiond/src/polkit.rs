//! Asking polkit. Behind a trait so authorization is tested without a polkit.

// Nothing calls polkit until Revert (#72) and Allow (#75) do; the tests exercise it.
#![allow(dead_code)]

use std::collections::HashMap;
use std::future::Future;

use zbus::Variant;

use crate::authz::{Decision, PolkitAction};

/// Something that can ask a user to authorize an action.
pub trait Authority: Send + Sync {
    /// Whether the owner of the system bus name `sender` is authorized for `action`, asking
    /// them for a password if the action calls for one.
    fn check(
        &self,
        sender: &str,
        action: PolkitAction,
    ) -> impl Future<Output = zbus::Result<bool>> + Send;
}

/// Carries out a [`Decision`]: true to go ahead. An error from polkit means "no".
pub async fn authorized(authority: &impl Authority, sender: &str, decision: Decision) -> bool {
    match decision {
        Decision::OneClick => true,
        Decision::NeedsPolkit(action) => authority.check(sender, action).await.unwrap_or(false),
    }
}

#[zbus::proxy(
    interface = "org.freedesktop.PolicyKit1.Authority",
    default_service = "org.freedesktop.PolicyKit1",
    default_path = "/org/freedesktop/PolicyKit1/Authority"
)]
trait PolicyKit {
    fn check_authorization(
        &self,
        subject: &(&str, HashMap<&str, Variant<'_>>),
        action_id: &str,
        details: HashMap<&str, &str>,
        flags: u32,
        cancellation_id: &str,
    ) -> zbus::Result<(bool, bool, HashMap<String, String>)>;
}

/// `AllowUserInteraction`: the authentication agent may prompt.
const INTERACT: u32 = 1;

/// The real polkit on the system bus.
pub struct Polkit(pub zbus::Connection);

impl Authority for Polkit {
    async fn check(&self, sender: &str, action: PolkitAction) -> zbus::Result<bool> {
        let proxy = PolicyKitProxy::new(&self.0).await?;
        // The subject is the bus name: a PID could be reused between check and use (T12).
        let subject = (
            "system-bus-name",
            HashMap::from([("name", Variant::from(sender))]),
        );
        let (authorized, _, _) = proxy
            .check_authorization(&subject, action.id(), HashMap::new(), INTERACT, "")
            .await?;
        Ok(authorized)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct Fake {
        answer: zbus::Result<bool>,
        asked: Mutex<Vec<(String, &'static str)>>,
    }

    // The trait is async for the real polkit; this one answers at once.
    #[allow(clippy::unused_async_trait_impl)]
    impl Authority for Fake {
        async fn check(&self, sender: &str, action: PolkitAction) -> zbus::Result<bool> {
            self.asked
                .lock()
                .unwrap()
                .push((sender.to_owned(), action.id()));
            self.answer.clone()
        }
    }

    fn fake(answer: zbus::Result<bool>) -> Fake {
        Fake {
            answer,
            asked: Mutex::new(Vec::new()),
        }
    }

    #[tokio::test]
    async fn one_click_never_asks_and_polkit_is_asked_about_the_bus_name() {
        let authority = fake(Ok(true));
        assert!(authorized(&authority, ":1.7", Decision::OneClick).await);
        assert_eq!(authority.asked.lock().unwrap().len(), 0);
        let ask = Decision::NeedsPolkit(PolkitAction::AllowHome);
        assert!(authorized(&authority, ":1.7", ask).await);
        assert_eq!(
            *authority.asked.lock().unwrap(),
            [(":1.7".to_owned(), "io.github.stratosp.phylax.allow-home")]
        );
    }

    #[tokio::test]
    async fn a_refusal_or_a_failing_polkit_is_a_no() {
        let ask = Decision::NeedsPolkit(PolkitAction::UnblockAll);
        assert!(!authorized(&fake(Ok(false)), ":1.7", ask).await);
        let broken = fake(Err(zbus::Error::Failure("no polkit".into())));
        assert!(!authorized(&broken, ":1.7", ask).await);
    }

    /// Every action the code can ask for is declared, with the strength ADR 0004 gives it.
    #[test]
    fn the_policy_file_declares_every_action() {
        let policy = include_str!("../../../dist/polkit/io.github.stratosp.phylax.policy");
        for (action, strength) in [
            (PolkitAction::AllowHome, "auth_self_keep"),
            (PolkitAction::AllowSystem, "auth_admin_keep"),
            (PolkitAction::ManageOthers, "auth_admin_keep"),
            (PolkitAction::UnblockAll, "auth_admin"),
        ] {
            let block = policy
                .split("<action id=\"")
                .find(|b| b.starts_with(&format!("{}\"", action.id())))
                .unwrap_or_else(|| panic!("{} is not declared", action.id()));
            let block = block.split("</action>").next().unwrap();
            assert!(block.contains(&format!("<allow_active>{strength}</allow_active>")));
            assert!(block.contains("<allow_any>auth_admin</allow_any>"));
        }
    }
}
